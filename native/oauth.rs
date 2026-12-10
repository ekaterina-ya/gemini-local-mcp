use crate::vault::StoredSecrets;
use anyhow::{Context, Result, bail};
use axum::{
    Json, Router,
    body::Body,
    extract::{
        DefaultBodyLimit, Form, Query, State,
        rejection::{FormRejection, JsonRejection},
    },
    http::{HeaderMap, HeaderValue, Request, StatusCode, header},
    middleware::Next,
    response::{Html, IntoResponse, Response},
    routing::{get, post},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use percent_encoding::{NON_ALPHANUMERIC, utf8_percent_encode};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::{
    collections::{HashMap, VecDeque},
    io::Read,
    sync::{Arc, Mutex},
    time::{SystemTime, UNIX_EPOCH},
};

pub(crate) const SCOPE: &str = "files:read";
const MAX_TOKEN_LEN: usize = 4096;
const MAX_REDIRECT_URIS: usize = 8;
const MAX_REDIRECT_URI_LEN: usize = 2048;
const MAX_STATE_LEN: usize = 512;
const MAX_USED_CODES: usize = 1024;
const MAX_FAILED_PER_MINUTE: usize = 5;
const RATE_LIMIT_WINDOW_SECS: u64 = 60;
const CSRF_TTL_SECS: u64 = 600;
const CODE_TTL_SECS: u64 = 120;
const ACCESS_TTL_SECS: u64 = 3600;
const REFRESH_TTL_SECS: u64 = 30 * 24 * 3600;
const OAUTH_BODY_LIMIT: usize = 8 * 1024;
const PASSCODE_ALPHABET: &[u8; 32] = b"23456789ABCDEFGHJKLMNPQRSTUVWXYZ";

pub(crate) struct OAuthState {
    public_url: String,
    allowed_hosts: Vec<String>,
    resource_uri: String,
    registration_secret: [u8; 32],
    token_secret: [u8; 32],
    passcode_hash: [u8; 32],
    used_codes: Mutex<HashMap<String, u64>>,
    failed_attempts: Mutex<VecDeque<u64>>,
}

impl OAuthState {
    pub(crate) fn from_env(public_url: &str) -> Result<(Arc<Self>, Option<String>)> {
        let master = match std::env::var("LOCAL_FILES_OAUTH_SECRET") {
            Ok(raw) => decode_hex_32(raw.trim())
                .context("LOCAL_FILES_OAUTH_SECRET must be exactly 64 hex characters (32 bytes)")?,
            Err(std::env::VarError::NotPresent) => random_bytes::<32>()?,
            Err(std::env::VarError::NotUnicode(_)) => {
                bail!("LOCAL_FILES_OAUTH_SECRET is not valid UTF-8")
            }
        };
        let (passcode, generated) = match std::env::var("LOCAL_FILES_PASSCODE") {
            Ok(raw) => {
                validate_passcode(&raw)?;
                (raw, None)
            }
            Err(std::env::VarError::NotPresent) => {
                let code = generate_passcode()?;
                (code.clone(), Some(code))
            }
            Err(std::env::VarError::NotUnicode(_)) => {
                bail!("LOCAL_FILES_PASSCODE is not valid UTF-8")
            }
        };
        let reg = derive_subkey(b"reg:", &master);
        let tok = derive_subkey(b"tok:", &master);
        let state = Self::new(public_url, reg, tok, &passcode)?;
        Ok((state, generated))
    }

    pub(crate) fn from_stored_secrets(
        public_url: &str,
        secrets: &StoredSecrets,
    ) -> Result<Arc<Self>> {
        let (reg, tok) = secrets
            .validate()
            .map_err(|_| anyhow::anyhow!("Invalid OAuth secrets payload"))?;
        Self::new(public_url, reg, tok, &secrets.passcode)
    }

    pub(crate) fn from_secrets_json(public_url: &str, bytes: &[u8]) -> Result<Arc<Self>> {
        let secrets = StoredSecrets::from_json(bytes)
            .map_err(|_| anyhow::anyhow!("Invalid OAuth secrets payload"))?;
        Self::from_stored_secrets(public_url, &secrets)
    }

    pub(crate) fn from_stdin(public_url: &str) -> Result<Arc<Self>> {
        let mut buf = Vec::new();
        std::io::stdin()
            .take(4097)
            .read_to_end(&mut buf)
            .map_err(|_| anyhow::anyhow!("Failed to read OAuth secrets from stdin"))?;
        if buf.len() > 4096 {
            bail!("Invalid OAuth secrets payload");
        }
        Self::from_secrets_json(public_url, &buf)
    }

    pub(crate) fn new(
        public_url: &str,
        registration_secret: [u8; 32],
        token_secret: [u8; 32],
        passcode: &str,
    ) -> Result<Arc<Self>> {
        let (normalized_url, allowed_hosts) = validate_public_url(public_url)?;
        validate_passcode(passcode)?;
        let resource_uri = format!("{normalized_url}/mcp");
        let passcode_hash = sha256(normalize_passcode(passcode).as_bytes());
        Ok(Arc::new(Self {
            public_url: normalized_url,
            allowed_hosts,
            resource_uri,
            registration_secret,
            token_secret,
            passcode_hash,
            used_codes: Mutex::new(HashMap::new()),
            failed_attempts: Mutex::new(VecDeque::new()),
        }))
    }

    pub(crate) fn allowed_hosts(&self) -> &[String] {
        &self.allowed_hosts
    }

    pub(crate) fn resource_metadata_url(&self) -> String {
        format!(
            "{}/.well-known/oauth-protected-resource/mcp",
            self.public_url
        )
    }

    fn verify_passcode(&self, candidate: &str) -> bool {
        if candidate.chars().any(char::is_control) {
            return false;
        }
        let hash = sha256(normalize_passcode(candidate).as_bytes());
        ct_eq(&hash, &self.passcode_hash)
    }

    fn is_rate_limited(&self, now: u64) -> bool {
        let Ok(mut attempts) = self.failed_attempts.lock() else {
            return true;
        };
        prune_attempts(&mut attempts, now);
        attempts.len() >= MAX_FAILED_PER_MINUTE
    }

    fn record_failed_attempt(&self, now: u64) {
        if let Ok(mut attempts) = self.failed_attempts.lock() {
            prune_attempts(&mut attempts, now);
            attempts.push_back(now);
        }
    }

    fn consume_code_jti(&self, jti: &str, exp: u64, now: u64) -> bool {
        let Ok(mut used) = self.used_codes.lock() else {
            return false;
        };
        used.retain(|_, v| *v > now);
        if used.contains_key(jti) || used.len() >= MAX_USED_CODES {
            return false;
        }
        used.insert(jti.to_owned(), exp);
        true
    }
}

fn prune_attempts(attempts: &mut VecDeque<u64>, now: u64) {
    let cutoff = now.saturating_sub(RATE_LIMIT_WINDOW_SECS);
    while attempts.front().is_some_and(|&ts| ts <= cutoff) {
        attempts.pop_front();
    }
}

pub(crate) fn router(state: Arc<OAuthState>) -> Router {
    Router::new()
        .route(
            "/.well-known/oauth-protected-resource",
            get(protected_resource_metadata),
        )
        .route(
            "/.well-known/oauth-protected-resource/mcp",
            get(protected_resource_metadata),
        )
        .route(
            "/.well-known/oauth-authorization-server",
            get(authorization_server_metadata),
        )
        .route("/register", post(register))
        .route("/authorize", get(authorize_get).post(authorize_post))
        .route("/token", post(token))
        .layer(DefaultBodyLimit::max(OAUTH_BODY_LIMIT))
        .with_state(state)
}

pub(crate) async fn require_bearer(
    State(state): State<Arc<OAuthState>>,
    request: Request<Body>,
    next: Next,
) -> Response {
    let Some(auth_header) = request
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
    else {
        return unauthorized(&state, None);
    };
    let Some(token) = strip_bearer(auth_header) else {
        return unauthorized(&state, Some("invalid_token"));
    };
    let Some(now) = now_unix() else {
        return (StatusCode::INTERNAL_SERVER_ERROR, "Clock error").into_response();
    };
    let Some(claims) = verify_token::<AccessClaims>(&state.token_secret, "access", token) else {
        return unauthorized(&state, Some("invalid_token"));
    };
    if claims.exp <= now || claims.aud != state.resource_uri || claims.scope != SCOPE {
        return unauthorized(&state, Some("invalid_token"));
    }
    next.run(request).await
}

fn strip_bearer(header_value: &str) -> Option<&str> {
    let (scheme, rest) = header_value.split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("bearer") {
        return None;
    }
    let token = rest.trim();
    if token.is_empty() {
        return None;
    }
    Some(token)
}

fn unauthorized(state: &OAuthState, error: Option<&str>) -> Response {
    let meta = state.resource_metadata_url();
    let header_val = match error {
        Some(err) => {
            format!("Bearer error=\"{err}\", resource_metadata=\"{meta}\", scope=\"{SCOPE}\"")
        }
        None => format!("Bearer resource_metadata=\"{meta}\", scope=\"{SCOPE}\""),
    };
    let mut headers = HeaderMap::new();
    if let Ok(val) = HeaderValue::from_str(&header_val) {
        headers.insert(header::WWW_AUTHENTICATE, val);
    }
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    (StatusCode::UNAUTHORIZED, headers).into_response()
}

fn oauth_error(status: StatusCode, code: &str, description: &str) -> Response {
    let mut headers = HeaderMap::new();
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    (
        status,
        headers,
        Json(json!({
            "error": code,
            "error_description": description,
        })),
    )
        .into_response()
}

async fn protected_resource_metadata(State(state): State<Arc<OAuthState>>) -> Response {
    Json(json!({
        "resource": state.resource_uri,
        "authorization_servers": [state.public_url],
        "scopes_supported": [SCOPE],
        "bearer_methods_supported": ["header"],
    }))
    .into_response()
}

async fn authorization_server_metadata(State(state): State<Arc<OAuthState>>) -> Response {
    Json(json!({
        "issuer": state.public_url,
        "authorization_endpoint": format!("{}/authorize", state.public_url),
        "token_endpoint": format!("{}/token", state.public_url),
        "registration_endpoint": format!("{}/register", state.public_url),
        "response_types_supported": ["code"],
        "grant_types_supported": ["authorization_code", "refresh_token"],
        "token_endpoint_auth_methods_supported": ["none"],
        "code_challenge_methods_supported": ["S256"],
        "scopes_supported": [SCOPE],
    }))
    .into_response()
}

#[derive(Deserialize)]
struct RegisterRequest {
    redirect_uris: Option<Vec<String>>,
    token_endpoint_auth_method: Option<String>,
}

#[derive(Serialize, Deserialize)]
struct ClientClaims {
    r: Vec<String>,
}

async fn register(
    State(state): State<Arc<OAuthState>>,
    payload: Result<Json<RegisterRequest>, JsonRejection>,
) -> Response {
    let req = match payload {
        Ok(Json(req)) => req,
        Err(rej) if rej.status() == StatusCode::PAYLOAD_TOO_LARGE => return rej.into_response(),
        Err(_) => {
            return oauth_error(
                StatusCode::BAD_REQUEST,
                "invalid_client_metadata",
                "Malformed JSON registration payload",
            );
        }
    };
    if let Some(method) = req.token_endpoint_auth_method.as_deref()
        && method != "none"
    {
        return oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_client_metadata",
            "Only public clients (token_endpoint_auth_method=none) are supported",
        );
    }
    let Some(redirect_uris) = req.redirect_uris else {
        return oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_redirect_uri",
            "redirect_uris is required",
        );
    };
    if redirect_uris.is_empty() || redirect_uris.len() > MAX_REDIRECT_URIS {
        return oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_redirect_uri",
            "Provide between 1 and 8 redirect_uris",
        );
    }
    for uri in &redirect_uris {
        if validate_redirect_uri(uri).is_err() {
            return oauth_error(
                StatusCode::BAD_REQUEST,
                "invalid_redirect_uri",
                "Each redirect_uri must be a valid https:// URL without fragments or userinfo",
            );
        }
    }
    let claims = ClientClaims {
        r: redirect_uris.clone(),
    };
    let Ok(client_id) = sign_token(&state.registration_secret, "client", &claims) else {
        return oauth_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "server_error",
            "Failed to sign client registration",
        );
    };
    if client_id.len() > MAX_TOKEN_LEN {
        return oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_client_metadata",
            "Combined redirect_uris exceed maximum supported size",
        );
    }
    let mut headers = HeaderMap::new();
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    (
        StatusCode::CREATED,
        headers,
        Json(json!({
            "client_id": client_id,
            "redirect_uris": redirect_uris,
            "grant_types": ["authorization_code", "refresh_token"],
            "response_types": ["code"],
            "token_endpoint_auth_method": "none",
        })),
    )
        .into_response()
}

#[derive(Deserialize)]
struct AuthorizeQuery {
    response_type: Option<String>,
    client_id: Option<String>,
    redirect_uri: Option<String>,
    code_challenge: Option<String>,
    code_challenge_method: Option<String>,
    state: Option<String>,
    scope: Option<String>,
    resource: Option<String>,
}

#[derive(Serialize, Deserialize)]
struct CsrfClaims {
    cid: String,
    ru: String,
    cc: String,
    st: Option<String>,
    res: String,
    sc: String,
    exp: u64,
}

async fn authorize_get(
    State(state): State<Arc<OAuthState>>,
    Query(query): Query<AuthorizeQuery>,
) -> Response {
    let Some(now) = now_unix() else {
        return (StatusCode::INTERNAL_SERVER_ERROR, "Clock error").into_response();
    };
    let Some(client_id) = query.client_id.as_deref() else {
        return (StatusCode::BAD_REQUEST, "Missing client_id").into_response();
    };
    let Some(redirect_uri) = query.redirect_uri.as_deref() else {
        return (StatusCode::BAD_REQUEST, "Missing redirect_uri").into_response();
    };
    let Some(client) =
        verify_token::<ClientClaims>(&state.registration_secret, "client", client_id)
    else {
        return (StatusCode::BAD_REQUEST, "Invalid client_id").into_response();
    };
    if !client.r.iter().any(|allowed| allowed == redirect_uri) {
        return (
            StatusCode::BAD_REQUEST,
            "redirect_uri does not match client",
        )
            .into_response();
    }
    let Ok(target_host) = validate_redirect_uri(redirect_uri) else {
        return (StatusCode::BAD_REQUEST, "Invalid redirect_uri").into_response();
    };
    if query.response_type.as_deref() != Some("code") {
        return (StatusCode::BAD_REQUEST, "Unsupported response_type").into_response();
    }
    if query.code_challenge_method.as_deref() != Some("S256") {
        return (
            StatusCode::BAD_REQUEST,
            "code_challenge_method must be S256",
        )
            .into_response();
    }
    let Some(code_challenge) = query.code_challenge.as_deref() else {
        return (StatusCode::BAD_REQUEST, "Missing code_challenge").into_response();
    };
    if !is_valid_challenge(code_challenge) {
        return (StatusCode::BAD_REQUEST, "Invalid code_challenge").into_response();
    }
    let Ok(scope) = validate_scope(query.scope.as_deref()) else {
        return (StatusCode::BAD_REQUEST, "Unsupported scope").into_response();
    };
    let Ok(resource) = validate_resource(query.resource.as_deref(), &state.public_url) else {
        return (StatusCode::BAD_REQUEST, "Invalid resource").into_response();
    };
    if let Some(st) = query.state.as_deref()
        && (st.len() > MAX_STATE_LEN || st.chars().any(char::is_control))
    {
        return (StatusCode::BAD_REQUEST, "Invalid state").into_response();
    }
    let csrf_claims = CsrfClaims {
        cid: client_id_hash(client_id),
        ru: redirect_uri.to_owned(),
        cc: code_challenge.to_owned(),
        st: query.state,
        res: resource,
        sc: scope.to_owned(),
        exp: now.saturating_add(CSRF_TTL_SECS),
    };
    let Ok(csrf) = sign_token(&state.token_secret, "csrf", &csrf_claims) else {
        return (StatusCode::INTERNAL_SERVER_ERROR, "Signing error").into_response();
    };
    if csrf.len() > MAX_TOKEN_LEN {
        return (StatusCode::BAD_REQUEST, "Authorization request too large").into_response();
    }
    authorize_html_response(StatusCode::OK, &target_host, &csrf, None)
}

#[derive(Deserialize)]
struct AuthorizeForm {
    csrf: Option<String>,
    passcode: Option<String>,
}

#[derive(Serialize, Deserialize)]
struct CodeClaims {
    jti: String,
    cid: String,
    ru: String,
    cc: String,
    res: String,
    sc: String,
    exp: u64,
}

async fn authorize_post(
    State(state): State<Arc<OAuthState>>,
    form: Result<Form<AuthorizeForm>, FormRejection>,
) -> Response {
    let Some(now) = now_unix() else {
        return (StatusCode::INTERNAL_SERVER_ERROR, "Clock error").into_response();
    };
    let form = match form {
        Ok(Form(form)) => form,
        Err(rej) if rej.status() == StatusCode::PAYLOAD_TOO_LARGE => return rej.into_response(),
        Err(_) => return (StatusCode::BAD_REQUEST, "Invalid form submission").into_response(),
    };
    let Some(csrf_raw) = form.csrf.as_deref() else {
        return (StatusCode::BAD_REQUEST, "Missing authorization session").into_response();
    };
    let Some(csrf) = verify_token::<CsrfClaims>(&state.token_secret, "csrf", csrf_raw) else {
        return (
            StatusCode::BAD_REQUEST,
            "Invalid or expired authorization session",
        )
            .into_response();
    };
    if csrf.exp <= now {
        return (StatusCode::BAD_REQUEST, "Authorization session expired").into_response();
    }
    let Ok(target_host) = validate_redirect_uri(&csrf.ru) else {
        return (StatusCode::BAD_REQUEST, "Invalid redirect_uri").into_response();
    };
    if state.is_rate_limited(now) {
        return authorize_html_response(
            StatusCode::TOO_MANY_REQUESTS,
            &target_host,
            csrf_raw,
            Some("Слишком много неверных попыток. Подождите минуту и попробуйте снова."),
        );
    }
    let passcode = form.passcode.as_deref().unwrap_or("");
    if !state.verify_passcode(passcode) {
        state.record_failed_attempt(now);
        return authorize_html_response(
            StatusCode::FORBIDDEN,
            &target_host,
            csrf_raw,
            Some("Неверный код доступа."),
        );
    }
    let Ok(jti_bytes) = random_bytes::<16>() else {
        return (StatusCode::INTERNAL_SERVER_ERROR, "Randomness error").into_response();
    };
    let code_claims = CodeClaims {
        jti: URL_SAFE_NO_PAD.encode(jti_bytes),
        cid: csrf.cid,
        ru: csrf.ru.clone(),
        cc: csrf.cc,
        res: csrf.res,
        sc: csrf.sc,
        exp: now.saturating_add(CODE_TTL_SECS),
    };
    let Ok(code) = sign_token(&state.token_secret, "code", &code_claims) else {
        return (StatusCode::INTERNAL_SERVER_ERROR, "Signing error").into_response();
    };
    if code.len() > MAX_TOKEN_LEN {
        return (StatusCode::BAD_REQUEST, "Authorization request too large").into_response();
    }
    let location = build_redirect_location(&csrf.ru, &code, csrf.st.as_deref());
    let Ok(loc_val) = HeaderValue::from_str(&location) else {
        return (StatusCode::INTERNAL_SERVER_ERROR, "Invalid redirect header").into_response();
    };
    let mut headers = HeaderMap::new();
    headers.insert(header::LOCATION, loc_val);
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    (StatusCode::SEE_OTHER, headers).into_response()
}

fn authorize_html_response(
    status: StatusCode,
    target_host: &str,
    csrf: &str,
    error_message: Option<&str>,
) -> Response {
    let host_escaped = html_escape(target_host);
    let csrf_escaped = html_escape(csrf);
    let error_html = match error_message {
        Some(msg) => format!("<p class=\"err\">{}</p>", html_escape(msg)),
        None => String::new(),
    };
    let body = format!(
        "<!doctype html><html lang=\"ru\"><head><meta charset=\"utf-8\">\
<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\
<title>Подтверждение доступа — Local Files MCP</title>\
<style>body{{font-family:system-ui,sans-serif;max-width:420px;margin:48px auto;padding:0 16px;color:#111}}\
.box{{border:1px solid #ddd;border-radius:10px;padding:20px}}input{{width:100%;box-sizing:border-box;padding:10px;margin:10px 0;font-size:16px}}\
button{{width:100%;padding:10px;font-size:16px;cursor:pointer}}.err{{color:#b00020}}</style></head>\
<body><div class=\"box\"><h2>Подтвердить доступ (только чтение)</h2>\
<p>Приложение <strong>{host_escaped}</strong> запрашивает доступ на чтение к подключённым локальным папкам.</p>\
{error_html}\
<form method=\"post\" action=\"/authorize\">\
<input type=\"hidden\" name=\"csrf\" value=\"{csrf_escaped}\">\
<label for=\"passcode\">Код доступа из приложения:</label>\
<input id=\"passcode\" name=\"passcode\" type=\"password\" autocomplete=\"one-time-code\" required autofocus>\
<button type=\"submit\">Разрешить доступ</button>\
</form></div></body></html>"
    );
    let mut headers = HeaderMap::new();
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(
            "default-src 'none'; style-src 'unsafe-inline'; form-action 'self' https:; frame-ancestors 'none'",
        ),
    );
    (status, headers, Html(body)).into_response()
}

#[derive(Deserialize)]
struct TokenForm {
    grant_type: Option<String>,
    code: Option<String>,
    redirect_uri: Option<String>,
    client_id: Option<String>,
    code_verifier: Option<String>,
    refresh_token: Option<String>,
    resource: Option<String>,
    scope: Option<String>,
}

#[derive(Serialize, Deserialize)]
struct AccessClaims {
    cid: String,
    aud: String,
    scope: String,
    exp: u64,
}

#[derive(Serialize, Deserialize)]
struct RefreshClaims {
    cid: String,
    aud: String,
    scope: String,
    exp: u64,
}

async fn token(
    State(state): State<Arc<OAuthState>>,
    form: Result<Form<TokenForm>, FormRejection>,
) -> Response {
    let Some(now) = now_unix() else {
        return oauth_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "server_error",
            "Clock error",
        );
    };
    let req = match form {
        Ok(Form(req)) => req,
        Err(rej) if rej.status() == StatusCode::PAYLOAD_TOO_LARGE => return rej.into_response(),
        Err(_) => {
            return oauth_error(
                StatusCode::BAD_REQUEST,
                "invalid_request",
                "Malformed token request body",
            );
        }
    };
    match req.grant_type.as_deref() {
        Some("authorization_code") => handle_authorization_code(&state, req, now),
        Some("refresh_token") => handle_refresh_token(&state, req, now),
        Some(_) => oauth_error(
            StatusCode::BAD_REQUEST,
            "unsupported_grant_type",
            "Supported grant_type values: authorization_code, refresh_token",
        ),
        None => oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "Missing grant_type",
        ),
    }
}

fn handle_authorization_code(state: &OAuthState, req: TokenForm, now: u64) -> Response {
    let Some(code_raw) = req.code.as_deref() else {
        return oauth_error(StatusCode::BAD_REQUEST, "invalid_request", "Missing code");
    };
    let Some(client_id) = req.client_id.as_deref() else {
        return oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "Missing client_id",
        );
    };
    let Some(redirect_uri) = req.redirect_uri.as_deref() else {
        return oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "Missing redirect_uri",
        );
    };
    let Some(verifier) = req.code_verifier.as_deref() else {
        return oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "Missing code_verifier",
        );
    };
    if !is_valid_verifier(verifier) {
        return oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_grant",
            "Invalid code_verifier format",
        );
    }
    let Some(claims) = verify_token::<CodeClaims>(&state.token_secret, "code", code_raw) else {
        return oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_grant",
            "Invalid authorization code",
        );
    };
    if claims.exp <= now
        || !ct_eq(claims.cid.as_bytes(), client_id_hash(client_id).as_bytes())
        || claims.ru != redirect_uri
    {
        return oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_grant",
            "Authorization code expired or does not match client",
        );
    }
    if let Some(res) = req.resource.as_deref() {
        let Ok(validated) = validate_resource(Some(res), &state.public_url) else {
            return oauth_error(
                StatusCode::BAD_REQUEST,
                "invalid_target",
                "Invalid resource",
            );
        };
        if validated != claims.res {
            return oauth_error(
                StatusCode::BAD_REQUEST,
                "invalid_grant",
                "Resource does not match authorization request",
            );
        }
    }
    let computed_challenge = URL_SAFE_NO_PAD.encode(sha256(verifier.as_bytes()));
    if !ct_eq(computed_challenge.as_bytes(), claims.cc.as_bytes()) {
        return oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_grant",
            "PKCE verification failed",
        );
    }
    if !state.consume_code_jti(&claims.jti, claims.exp, now) {
        return oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_grant",
            "Authorization code has already been used",
        );
    }
    issue_token_pair(state, &claims.cid, &claims.sc, now)
}

fn handle_refresh_token(state: &OAuthState, req: TokenForm, now: u64) -> Response {
    let Some(refresh_raw) = req.refresh_token.as_deref() else {
        return oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "Missing refresh_token",
        );
    };
    let Some(claims) = verify_token::<RefreshClaims>(&state.token_secret, "refresh", refresh_raw)
    else {
        return oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_grant",
            "Invalid refresh_token",
        );
    };
    if claims.exp <= now || claims.aud != state.resource_uri {
        return oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_grant",
            "Refresh token expired",
        );
    }
    if let Some(client_id) = req.client_id.as_deref()
        && !ct_eq(claims.cid.as_bytes(), client_id_hash(client_id).as_bytes())
    {
        return oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_grant",
            "client_id does not match refresh_token",
        );
    }
    if let Some(res) = req.resource.as_deref()
        && validate_resource(Some(res), &state.public_url).is_err()
    {
        return oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_target",
            "Invalid resource",
        );
    }
    if let Some(scope) = req.scope.as_deref()
        && validate_scope(Some(scope)).is_err()
    {
        return oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_scope",
            "Unsupported scope",
        );
    }
    issue_token_pair(state, &claims.cid, &claims.scope, now)
}

fn issue_token_pair(state: &OAuthState, client_id: &str, scope: &str, now: u64) -> Response {
    let access = AccessClaims {
        cid: client_id.to_owned(),
        aud: state.resource_uri.clone(),
        scope: scope.to_owned(),
        exp: now.saturating_add(ACCESS_TTL_SECS),
    };
    let refresh = RefreshClaims {
        cid: client_id.to_owned(),
        aud: state.resource_uri.clone(),
        scope: scope.to_owned(),
        exp: now.saturating_add(REFRESH_TTL_SECS),
    };
    let (Ok(access_token), Ok(refresh_token)) = (
        sign_token(&state.token_secret, "access", &access),
        sign_token(&state.token_secret, "refresh", &refresh),
    ) else {
        return oauth_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "server_error",
            "Failed to sign tokens",
        );
    };
    let mut headers = HeaderMap::new();
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    (
        StatusCode::OK,
        headers,
        Json(json!({
            "access_token": access_token,
            "token_type": "Bearer",
            "expires_in": ACCESS_TTL_SECS,
            "refresh_token": refresh_token,
            "scope": scope,
        })),
    )
        .into_response()
}

pub(crate) fn validate_public_url(raw: &str) -> Result<(String, Vec<String>)> {
    anyhow::ensure!(
        !raw.is_empty() && !raw.chars().any(|c| c.is_control() || c.is_whitespace()),
        "public_url must not be empty or contain whitespace"
    );
    let trimmed = raw.strip_suffix('/').unwrap_or(raw);
    let authority = trimmed
        .strip_prefix("https://")
        .context("public_url must start with https://")?;
    anyhow::ensure!(
        !authority.contains(['/', '?', '#', '@']),
        "public_url must be origin-only (https://<host>[:<port>]) without path, query, fragment or userinfo"
    );
    let host = parse_authority_host(authority).context("public_url has invalid host or port")?;
    let mut allowed = vec![authority.to_ascii_lowercase()];
    let bare = host.to_ascii_lowercase();
    if !allowed.contains(&bare) {
        allowed.push(bare);
    }
    Ok((trimmed.to_owned(), allowed))
}

fn validate_redirect_uri(raw: &str) -> Result<String, &'static str> {
    if raw.is_empty()
        || raw.len() > MAX_REDIRECT_URI_LEN
        || !raw.is_ascii()
        || raw.chars().any(|c| c.is_control() || c.is_whitespace())
        || raw.contains(['#', '"', '<', '>', '\\', '`'])
    {
        return Err("invalid redirect_uri");
    }
    let rest = raw.strip_prefix("https://").ok_or("https required")?;
    let authority = rest.split(['/', '?']).next().unwrap_or("");
    if authority.contains('@') {
        return Err("userinfo not allowed");
    }
    parse_authority_host(authority).ok_or("invalid host")
}

fn parse_authority_host(authority: &str) -> Option<String> {
    if authority.is_empty() {
        return None;
    }
    if let Some(rest) = authority.strip_prefix('[') {
        let (addr, tail) = rest.split_once(']')?;
        if addr.is_empty()
            || !addr
                .bytes()
                .all(|b| b.is_ascii_hexdigit() || b == b':' || b == b'.')
        {
            return None;
        }
        if !tail.is_empty() {
            let port_str = tail.strip_prefix(':')?;
            let port: u16 = port_str.parse().ok()?;
            if port == 0 {
                return None;
            }
        }
        return Some(format!("[{addr}]"));
    }
    let (host, port_opt) = match authority.split_once(':') {
        Some((h, p)) => (h, Some(p)),
        None => (authority, None),
    };
    if let Some(port_str) = port_opt {
        if port_str.contains(':') {
            return None;
        }
        let port: u16 = port_str.parse().ok()?;
        if port == 0 {
            return None;
        }
    }
    if host.is_empty()
        || host.starts_with(['.', '-'])
        || host.ends_with(['.', '-'])
        || host.contains("..")
        || !host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.')
    {
        return None;
    }
    Some(host.to_owned())
}

fn validate_scope(raw: Option<&str>) -> Result<&'static str, ()> {
    let Some(raw) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(SCOPE);
    };
    if raw.split_whitespace().all(|part| part == SCOPE) {
        Ok(SCOPE)
    } else {
        Err(())
    }
}

fn validate_resource(raw: Option<&str>, public_url: &str) -> Result<String, ()> {
    let expected = format!("{public_url}/mcp");
    let Some(raw) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(expected);
    };
    let trimmed = raw.strip_suffix('/').unwrap_or(raw);
    if trimmed == expected || trimmed == public_url {
        Ok(expected)
    } else {
        Err(())
    }
}

fn is_valid_challenge(value: &str) -> bool {
    (43..=128).contains(&value.len())
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn is_valid_verifier(value: &str) -> bool {
    (43..=128).contains(&value.len())
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~'))
}

fn build_redirect_location(redirect_uri: &str, code: &str, state: Option<&str>) -> String {
    let sep = if redirect_uri.contains('?') { '&' } else { '?' };
    let encoded_code = utf8_percent_encode(code, NON_ALPHANUMERIC);
    let mut url = format!("{redirect_uri}{sep}code={encoded_code}");
    if let Some(st) = state {
        let encoded_state = utf8_percent_encode(st, NON_ALPHANUMERIC);
        url.push_str(&format!("&state={encoded_state}"));
    }
    url
}

fn html_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#x27;"),
            _ => out.push(ch),
        }
    }
    out
}

fn normalize_passcode(raw: &str) -> String {
    raw.chars()
        .filter(|c| !matches!(c, '-' | ' '))
        .map(|c| c.to_ascii_uppercase())
        .collect()
}

pub(crate) fn validate_passcode(raw: &str) -> Result<()> {
    anyhow::ensure!(
        !raw.chars().any(char::is_control),
        "Passcode must not contain control characters"
    );
    let norm = normalize_passcode(raw);
    anyhow::ensure!(
        (8..=128).contains(&norm.chars().count()),
        "Passcode must contain between 8 and 128 significant characters"
    );
    Ok(())
}

pub(crate) fn generate_passcode() -> Result<String> {
    let bytes = random_bytes::<8>()?;
    let mut out = String::with_capacity(9);
    for (i, b) in bytes.iter().enumerate() {
        if i == 4 {
            out.push('-');
        }
        out.push(PASSCODE_ALPHABET[(b & 31) as usize] as char);
    }
    Ok(out)
}

#[cfg_attr(
    not(all(feature = "desktop", any(target_os = "macos", target_os = "windows"))),
    allow(dead_code)
)]
pub(crate) fn generate_hex_32() -> Result<String> {
    let bytes = random_bytes::<32>()?;
    let mut out = String::with_capacity(64);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    Ok(out)
}

pub(crate) fn decode_hex_32(hex: &str) -> Result<[u8; 32]> {
    anyhow::ensure!(
        hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_hexdigit()),
        "Expected 64 hexadecimal characters"
    );
    let mut out = [0u8; 32];
    for (i, chunk) in hex.as_bytes().as_chunks::<2>().0.iter().enumerate() {
        let s = std::str::from_utf8(chunk)?;
        out[i] = u8::from_str_radix(s, 16)?;
    }
    Ok(out)
}

fn client_id_hash(client_id: &str) -> String {
    URL_SAFE_NO_PAD.encode(sha256(client_id.as_bytes()))
}

fn random_bytes<const N: usize>() -> Result<[u8; N]> {
    let mut buf = [0u8; N];
    getrandom::fill(&mut buf).map_err(|e| anyhow::anyhow!("Random generator failed: {e}"))?;
    Ok(buf)
}

fn now_unix() -> Option<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .map(|d| d.as_secs())
}

fn derive_subkey(label: &[u8], master: &[u8; 32]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(label);
    hasher.update(master);
    hasher.finalize().into()
}

fn sha256(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

fn hmac_sha256(key: &[u8; 32], msg: &[u8]) -> [u8; 32] {
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..32 {
        ipad[i] ^= key[i];
        opad[i] ^= key[i];
    }
    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(msg);
    let inner_hash = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_hash);
    outer.finalize().into()
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn sign_token<T: Serialize>(secret: &[u8; 32], kind: &str, claims: &T) -> Result<String, ()> {
    let json = serde_json::to_vec(claims).map_err(|_| ())?;
    let payload = URL_SAFE_NO_PAD.encode(json);
    let input = format!("{kind}.{payload}");
    let mac = hmac_sha256(secret, input.as_bytes());
    Ok(format!("{payload}.{}", URL_SAFE_NO_PAD.encode(mac)))
}

fn verify_token<T: DeserializeOwned>(secret: &[u8; 32], kind: &str, raw: &str) -> Option<T> {
    if raw.len() > MAX_TOKEN_LEN {
        return None;
    }
    let (payload, sig_b64) = raw.split_once('.')?;
    let sig = URL_SAFE_NO_PAD.decode(sig_b64).ok()?;
    let expected = hmac_sha256(secret, format!("{kind}.{payload}").as_bytes());
    if !ct_eq(&sig, &expected) {
        return None;
    }
    let bytes = URL_SAFE_NO_PAD.decode(payload).ok()?;
    serde_json::from_slice(&bytes).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_state() -> Arc<OAuthState> {
        OAuthState::new(
            "https://box.tailnet.ts.net",
            [0x41u8; 32],
            [0x42u8; 32],
            "ABCD-2345",
        )
        .unwrap()
    }

    #[test]
    fn token_signing_domain_separation_and_length_cap() {
        let secret = [7u8; 32];
        let claims = AccessClaims {
            cid: "c1".into(),
            aud: "https://box.tailnet.ts.net/mcp".into(),
            scope: SCOPE.into(),
            exp: u64::MAX,
        };
        let tok = sign_token(&secret, "access", &claims).unwrap();
        assert!(verify_token::<AccessClaims>(&secret, "access", &tok).is_some());
        assert!(verify_token::<AccessClaims>(&secret, "refresh", &tok).is_none());
        assert!(verify_token::<AccessClaims>(&[8u8; 32], "access", &tok).is_none());
        let oversized = "a".repeat(MAX_TOKEN_LEN + 1);
        assert!(verify_token::<AccessClaims>(&secret, "access", &oversized).is_none());
    }

    #[test]
    fn public_url_validation_rejects_paths_and_non_https() {
        let (url, hosts) = validate_public_url("https://my-mac.ts.net:8443/").unwrap();
        assert_eq!(url, "https://my-mac.ts.net:8443");
        assert_eq!(hosts, vec!["my-mac.ts.net:8443", "my-mac.ts.net"]);
        for bad in [
            "",
            "http://my-mac.ts.net",
            "https://my-mac.ts.net/subpath",
            "https://my-mac.ts.net?a=1",
            "https://my-mac.ts.net#frag",
            "https://user@my-mac.ts.net",
            "https://",
            "https://my-mac.ts.net:0",
        ] {
            assert!(validate_public_url(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn redirect_uri_validation_rejects_unsafe_values() {
        assert_eq!(
            validate_redirect_uri("https://gemini.google.com/oauth/cb?a=1").unwrap(),
            "gemini.google.com"
        );
        let too_long = format!(
            "https://gemini.google.com/{}",
            "a".repeat(MAX_REDIRECT_URI_LEN)
        );
        for bad in [
            "http://gemini.google.com/cb",
            "https://",
            "https:///cb",
            "https://user:pass@gemini.google.com/cb",
            "https://gemini.google.com/cb#frag",
            "https://gemini.google.com/cb space",
            "https://gemini.google.com/cb\r\n",
            "https://gemini.google.com/путь",
            "https://gemini.google.com/cb\"quote",
            "https://gemini.google.com/cb<tag>",
            &too_long,
        ] {
            assert!(validate_redirect_uri(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn passcode_normalization_and_validation() {
        assert!(validate_passcode("---- ----").is_err());
        assert!(validate_passcode("short12").is_err());
        assert!(validate_passcode("ABCD-2345\n").is_err());
        let state = test_state();
        assert!(state.verify_passcode("abcd2345"));
        assert!(state.verify_passcode("ABCD-2345"));
        assert!(!state.verify_passcode("ABCD-2346"));
        let generated = generate_passcode().unwrap();
        assert_eq!(generated.len(), 9);
        assert_eq!(&generated[4..5], "-");
        assert!(validate_passcode(&generated).is_ok());
    }

    #[test]
    fn html_escaping_and_redirect_location_building() {
        assert_eq!(
            html_escape("<script>\"'&"),
            "&lt;script&gt;&quot;&#x27;&amp;"
        );
        assert_eq!(
            build_redirect_location("https://gemini.google.com/cb", "c+1", None),
            "https://gemini.google.com/cb?code=c%2B1"
        );
        assert_eq!(
            build_redirect_location("https://gemini.google.com/cb?x=1", "c1", Some("a&b=c")),
            "https://gemini.google.com/cb?x=1&code=c1&state=a%26b%3Dc"
        );
    }

    #[test]
    fn used_codes_replay_and_fail_closed_when_full() {
        let state = test_state();
        let now = 1_000_000;
        assert!(state.consume_code_jti("jti-1", now + 120, now));
        assert!(!state.consume_code_jti("jti-1", now + 120, now));
        for i in 1..MAX_USED_CODES {
            assert!(state.consume_code_jti(&format!("jti-fill-{i}"), now + 120, now));
        }
        // Full with active entries -> fail-closed.
        assert!(!state.consume_code_jti("jti-overflow", now + 120, now));
        // Once expired, entries are pruned and new codes work again.
        assert!(state.consume_code_jti("jti-after-exp", now + 300, now + 121));
    }

    #[test]
    fn rate_limit_blocks_after_five_failures() {
        let state = test_state();
        let now = 1_000_000;
        for _ in 0..MAX_FAILED_PER_MINUTE {
            assert!(!state.is_rate_limited(now));
            state.record_failed_attempt(now);
        }
        assert!(state.is_rate_limited(now));
        assert!(!state.is_rate_limited(now + RATE_LIMIT_WINDOW_SECS + 1));
    }

    #[test]
    fn pkce_verifier_and_resource_scope_validation() {
        assert!(!is_valid_verifier(&"a".repeat(42)));
        assert!(!is_valid_verifier(&format!("{}!", "a".repeat(43))));
        assert!(is_valid_verifier(&"a".repeat(43)));
        assert_eq!(validate_scope(None).unwrap(), SCOPE);
        assert_eq!(validate_scope(Some("files:read")).unwrap(), SCOPE);
        assert!(validate_scope(Some("files:write")).is_err());
        assert_eq!(
            validate_resource(
                Some("https://box.tailnet.ts.net/mcp/"),
                "https://box.tailnet.ts.net"
            )
            .unwrap(),
            "https://box.tailnet.ts.net/mcp"
        );
        assert_eq!(
            validate_resource(
                Some("https://box.tailnet.ts.net"),
                "https://box.tailnet.ts.net"
            )
            .unwrap(),
            "https://box.tailnet.ts.net/mcp"
        );
        assert!(
            validate_resource(
                Some("https://evil.example/mcp"),
                "https://box.tailnet.ts.net"
            )
            .is_err()
        );
    }

    #[test]
    fn decode_hex_32_validation() {
        assert!(decode_hex_32(&"ab".repeat(32)).is_ok());
        assert!(decode_hex_32("short").is_err());
        assert!(decode_hex_32(&"zz".repeat(32)).is_err());
        assert!(decode_hex_32(&"+a".repeat(32)).is_err());
    }

    #[test]
    fn expired_tokens_are_rejected_for_all_kinds() {
        let state = test_state();
        let past = 100;
        let now = 200;

        let expired_access = sign_token(
            &state.token_secret,
            "access",
            &AccessClaims {
                cid: client_id_hash("c1"),
                aud: state.resource_uri.clone(),
                scope: SCOPE.into(),
                exp: past,
            },
        )
        .unwrap();
        let verified_access =
            verify_token::<AccessClaims>(&state.token_secret, "access", &expired_access).unwrap();
        assert!(verified_access.exp <= now);

        let expired_csrf = sign_token(
            &state.token_secret,
            "csrf",
            &CsrfClaims {
                cid: client_id_hash("c1"),
                ru: "https://gemini.google.com/cb".into(),
                cc: "a".repeat(43),
                st: None,
                res: state.resource_uri.clone(),
                sc: SCOPE.into(),
                exp: past,
            },
        )
        .unwrap();
        let verified_csrf =
            verify_token::<CsrfClaims>(&state.token_secret, "csrf", &expired_csrf).unwrap();
        assert!(verified_csrf.exp <= now);

        let verifier = "a".repeat(43);
        let challenge = URL_SAFE_NO_PAD.encode(sha256(verifier.as_bytes()));
        let expired_code = sign_token(
            &state.token_secret,
            "code",
            &CodeClaims {
                jti: "jti-exp".into(),
                cid: client_id_hash("c1"),
                ru: "https://gemini.google.com/cb".into(),
                cc: challenge,
                res: state.resource_uri.clone(),
                sc: SCOPE.into(),
                exp: past,
            },
        )
        .unwrap();
        let code_resp = handle_authorization_code(
            &state,
            TokenForm {
                grant_type: Some("authorization_code".into()),
                code: Some(expired_code),
                redirect_uri: Some("https://gemini.google.com/cb".into()),
                client_id: Some("c1".into()),
                code_verifier: Some(verifier),
                refresh_token: None,
                resource: None,
                scope: None,
            },
            now,
        );
        assert_eq!(code_resp.status(), StatusCode::BAD_REQUEST);

        let expired_refresh = sign_token(
            &state.token_secret,
            "refresh",
            &RefreshClaims {
                cid: client_id_hash("c1"),
                aud: state.resource_uri.clone(),
                scope: SCOPE.into(),
                exp: past,
            },
        )
        .unwrap();
        let refresh_resp = handle_refresh_token(
            &state,
            TokenForm {
                grant_type: Some("refresh_token".into()),
                code: None,
                redirect_uri: None,
                client_id: Some("c1".into()),
                code_verifier: None,
                refresh_token: Some(expired_refresh),
                resource: None,
                scope: None,
            },
            now,
        );
        assert_eq!(refresh_resp.status(), StatusCode::BAD_REQUEST);
    }

    #[test]
    fn rotating_token_secret_invalidates_tokens_but_preserves_client_id() {
        let before = test_state();
        let after = OAuthState::new(
            "https://box.tailnet.ts.net",
            before.registration_secret,
            [0x99u8; 32],
            "EFGH-6789",
        )
        .unwrap();

        let redirect_uri = "https://oauth-redirect.googleusercontent.com/r/x";
        let client_id = sign_token(
            &before.registration_secret,
            "client",
            &ClientClaims {
                r: vec![redirect_uri.into()],
            },
        )
        .unwrap();
        let verifier = "a".repeat(43);
        let challenge = URL_SAFE_NO_PAD.encode(sha256(verifier.as_bytes()));
        let cid_h = client_id_hash(&client_id);

        let old_access = sign_token(
            &before.token_secret,
            "access",
            &AccessClaims {
                cid: cid_h.clone(),
                aud: before.resource_uri.clone(),
                scope: SCOPE.into(),
                exp: u64::MAX,
            },
        )
        .unwrap();
        let old_refresh = sign_token(
            &before.token_secret,
            "refresh",
            &RefreshClaims {
                cid: cid_h.clone(),
                aud: before.resource_uri.clone(),
                scope: SCOPE.into(),
                exp: u64::MAX,
            },
        )
        .unwrap();
        let old_code = sign_token(
            &before.token_secret,
            "code",
            &CodeClaims {
                jti: "jti-old".into(),
                cid: cid_h.clone(),
                ru: redirect_uri.into(),
                cc: challenge.clone(),
                res: before.resource_uri.clone(),
                sc: SCOPE.into(),
                exp: u64::MAX,
            },
        )
        .unwrap();
        let old_csrf = sign_token(
            &before.token_secret,
            "csrf",
            &CsrfClaims {
                cid: cid_h.clone(),
                ru: redirect_uri.into(),
                cc: challenge.clone(),
                st: None,
                res: before.resource_uri.clone(),
                sc: SCOPE.into(),
                exp: u64::MAX,
            },
        )
        .unwrap();

        // All old session artifacts and passcode must be rejected after rotation.
        assert!(verify_token::<AccessClaims>(&after.token_secret, "access", &old_access).is_none());
        assert!(
            verify_token::<RefreshClaims>(&after.token_secret, "refresh", &old_refresh).is_none()
        );
        assert!(verify_token::<CodeClaims>(&after.token_secret, "code", &old_code).is_none());
        assert!(verify_token::<CsrfClaims>(&after.token_secret, "csrf", &old_csrf).is_none());
        assert!(!after.verify_passcode("ABCD-2345"));
        assert!(after.verify_passcode("EFGH-6789"));

        // Cached client_id stays valid and can complete a fresh authorization code exchange.
        assert!(
            verify_token::<ClientClaims>(&after.registration_secret, "client", &client_id)
                .is_some()
        );
        let new_code = sign_token(
            &after.token_secret,
            "code",
            &CodeClaims {
                jti: "jti-new".into(),
                cid: cid_h,
                ru: redirect_uri.into(),
                cc: challenge,
                res: after.resource_uri.clone(),
                sc: SCOPE.into(),
                exp: 2_000_000,
            },
        )
        .unwrap();
        let resp = handle_authorization_code(
            &after,
            TokenForm {
                grant_type: Some("authorization_code".into()),
                code: Some(new_code),
                redirect_uri: Some(redirect_uri.into()),
                client_id: Some(client_id),
                code_verifier: Some(verifier),
                refresh_token: None,
                resource: None,
                scope: None,
            },
            1_000_000,
        );
        assert_eq!(resp.status(), StatusCode::OK);
    }

    #[test]
    fn from_secrets_json_validates_and_never_leaks_secret_in_error() {
        let secrets = StoredSecrets {
            version: 1,
            registration_secret: "11".repeat(32),
            token_secret: "22".repeat(32),
            passcode: "ABCD-2345".into(),
        };
        let compact = secrets.to_compact_json().unwrap();
        let state = OAuthState::from_secrets_json("https://box.tailnet.ts.net", compact.as_bytes())
            .unwrap();
        assert!(state.verify_passcode("ABCD-2345"));

        let leak_marker = "SUPER_SECRET_LEAK_MARKER_9999";
        let bad = format!(r#"{{"version":2,"passcode":"{leak_marker}"}}"#);
        let err = OAuthState::from_secrets_json("https://box.tailnet.ts.net", bad.as_bytes())
            .err()
            .unwrap()
            .to_string();
        assert!(!err.contains(leak_marker), "{err}");
    }
}
