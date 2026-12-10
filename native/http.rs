use crate::{
    config::Config,
    mcp,
    oauth::{self, OAuthState},
};
use anyhow::Result;
use axum::{Json, Router, middleware, routing::get};
use rmcp::transport::streamable_http_server::{
    StreamableHttpServerConfig, StreamableHttpService, session::local::LocalSessionManager,
};
use serde_json::json;
use std::{
    net::{Ipv4Addr, SocketAddr},
    path::PathBuf,
    sync::Arc,
};
use tokio::net::TcpListener;

const MCP_BODY_LIMIT: usize = 1024 * 1024;
pub(crate) const DEFAULT_PORT: u16 = 8787;

pub(crate) fn build_router(config: PathBuf, oauth: Arc<OAuthState>) -> Router {
    // Share one Server instance across all HTTP requests so Semaphore(1) bounds concurrency.
    let server = mcp::Server::new(config);
    let mut mcp_config = StreamableHttpServerConfig::default();
    mcp_config.json_response = true;
    mcp_config.legacy_session_mode = false;
    mcp_config.max_request_body_bytes = MCP_BODY_LIMIT;
    for host in oauth.allowed_hosts() {
        if !mcp_config.allowed_hosts.contains(host) {
            mcp_config.allowed_hosts.push(host.clone());
        }
    }
    let mcp_service = StreamableHttpService::new(
        move || Ok(server.clone()),
        Arc::new(LocalSessionManager::default()),
        mcp_config,
    );
    let protected_mcp =
        Router::new()
            .nest_service("/mcp", mcp_service)
            .layer(middleware::from_fn_with_state(
                oauth.clone(),
                oauth::require_bearer,
            ));

    Router::new()
        .route(
            "/healthz",
            get(|| async { Json(json!({ "ok": true, "service": "gemini-local-mcp" })) }),
        )
        .merge(oauth::router(oauth))
        .merge(protected_mcp)
}

pub(crate) fn serve_with_oauth(
    config: PathBuf,
    oauth: Arc<OAuthState>,
    port: u16,
    generated_passcode: Option<String>,
) -> Result<()> {
    Config::load(&config)?;
    let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .max_blocking_threads(2)
        .build()?
        .block_on(async move {
            let listener = TcpListener::bind(addr).await?;
            let app = build_router(config, oauth);
            eprintln!("Gemini Local MCP HTTP ready on http://{addr}/mcp (read-only)");
            if let Some(code) = generated_passcode {
                eprintln!("OAuth access code (auto-generated): {code}");
            }
            axum::serve(listener, app)
                .with_graceful_shutdown(shutdown_signal())
                .await?;
            anyhow::Ok(())
        })
}

pub fn serve(config: PathBuf, public_url: String, port: u16, secrets_stdin: bool) -> Result<()> {
    let (oauth, generated_passcode) = if secrets_stdin {
        (OAuthState::from_stdin(&public_url)?, None)
    } else {
        OAuthState::from_env(&public_url)?
    };
    serve_with_oauth(config, oauth, port, generated_passcode)
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sig) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            sig.recv().await;
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();
    tokio::select! {
        () = ctrl_c => {},
        () = terminate => {},
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
    use percent_encoding::{NON_ALPHANUMERIC, utf8_percent_encode};
    use serde_json::Value;
    use sha2::{Digest, Sha256};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    async fn http_raw(
        addr: SocketAddr,
        method: &str,
        path: &str,
        host: &str,
        headers: &[(&str, &str)],
        body: &str,
    ) -> (u16, String, String) {
        let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        let mut req = format!(
            "{method} {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\nContent-Length: {}\r\n",
            body.len()
        );
        for (k, v) in headers {
            req.push_str(&format!("{k}: {v}\r\n"));
        }
        req.push_str("\r\n");
        req.push_str(body);
        stream.write_all(req.as_bytes()).await.unwrap();
        let mut resp = Vec::new();
        stream.read_to_end(&mut resp).await.unwrap();
        let text = String::from_utf8_lossy(&resp).into_owned();
        let (head, body_part) = text.split_once("\r\n\r\n").unwrap();
        let status: u16 = head
            .lines()
            .next()
            .unwrap()
            .split_whitespace()
            .nth(1)
            .unwrap()
            .parse()
            .unwrap();
        let decoded_body = if head
            .to_ascii_lowercase()
            .contains("transfer-encoding: chunked")
        {
            decode_chunked(body_part)
        } else {
            body_part.to_owned()
        };
        (status, head.to_owned(), decoded_body)
    }

    fn decode_chunked(raw: &str) -> String {
        let mut out = String::new();
        let mut rest = raw;
        while let Some((size_hex, tail)) = rest.split_once("\r\n") {
            let Ok(len) = usize::from_str_radix(size_hex.trim(), 16) else {
                break;
            };
            if len == 0 {
                break;
            }
            out.push_str(&tail[..len.min(tail.len())]);
            rest = tail.get(len + 2..).unwrap_or("");
        }
        out
    }

    fn header_value(head: &str, name: &str) -> Option<String> {
        let lower = name.to_ascii_lowercase();
        for line in head.lines().skip(1) {
            if let Some((k, v)) = line.split_once(':')
                && k.trim().to_ascii_lowercase() == lower
            {
                return Some(v.trim().to_owned());
            }
        }
        None
    }

    #[tokio::test]
    async fn full_oauth_and_mcp_streamable_http_flow() {
        let temp = tempfile::tempdir().unwrap();
        let docs_dir = temp.path().join("docs");
        std::fs::create_dir(&docs_dir).unwrap();
        std::fs::write(docs_dir.join("hello.txt"), "Привет Gemini MCP").unwrap();
        let config_path = temp.path().join("folders.json");
        let mut cfg = Config {
            version: 1,
            roots: vec![],
            next_root_id: 1,
        };
        cfg.add(&docs_dir).unwrap();
        cfg.save(&config_path).unwrap();

        let public_url = "https://my-mac.tailnet.ts.net";
        let public_host = "my-mac.tailnet.ts.net";
        let oauth = OAuthState::new(public_url, [0x54u8; 32], [0x55u8; 32], "ABCD-2345").unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = build_router(config_path, oauth);
        let handle = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        // 1. Health check
        let (status, _, body) = http_raw(addr, "GET", "/healthz", "127.0.0.1", &[], "").await;
        assert_eq!(status, 200);
        let health: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(health["ok"], true);
        assert_eq!(health["service"], "gemini-local-mcp");

        // 2. All methods on /mcp without token -> 401 with WWW-Authenticate
        for method in ["POST", "GET", "DELETE"] {
            let (status, head, _) = http_raw(addr, method, "/mcp", public_host, &[], "").await;
            assert_eq!(status, 401, "{method}");
            let www = header_value(&head, "www-authenticate").unwrap();
            assert!(www.contains("resource_metadata=\"https://my-mac.tailnet.ts.net/.well-known/oauth-protected-resource/mcp\""));
            assert!(!www.contains("invalid_token"));
        }

        // 3. Invalid Bearer -> 401 with error="invalid_token"
        let (status, head, _) = http_raw(
            addr,
            "POST",
            "/mcp",
            public_host,
            &[("Authorization", "Bearer bogus.token")],
            "{}",
        )
        .await;
        assert_eq!(status, 401);
        assert!(
            header_value(&head, "www-authenticate")
                .unwrap()
                .contains("error=\"invalid_token\"")
        );

        // 4. Oversized OAuth body -> 413
        let big = format!(
            "{{\"redirect_uris\":[\"https://a.example/{}\"]}}",
            "x".repeat(9000)
        );
        let (status, _, _) = http_raw(
            addr,
            "POST",
            "/register",
            public_host,
            &[("Content-Type", "application/json")],
            &big,
        )
        .await;
        assert_eq!(status, 413);

        // 5. Discovery endpoints
        let (status, _, body) = http_raw(
            addr,
            "GET",
            "/.well-known/oauth-protected-resource/mcp",
            public_host,
            &[],
            "",
        )
        .await;
        assert_eq!(status, 200);
        let prm: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(prm["resource"], "https://my-mac.tailnet.ts.net/mcp");
        assert_eq!(prm["authorization_servers"][0], public_url);

        let (status, _, body) = http_raw(
            addr,
            "GET",
            "/.well-known/oauth-authorization-server",
            public_host,
            &[],
            "",
        )
        .await;
        assert_eq!(status, 200);
        let asm: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(
            asm["registration_endpoint"],
            "https://my-mac.tailnet.ts.net/register"
        );

        // 6. Dynamic Client Registration
        let redirect_uri = "https://gemini.google.com/oauth/callback?from=test";
        let reg_body = json!({
            "redirect_uris": [redirect_uri],
            "token_endpoint_auth_method": "none"
        })
        .to_string();
        let (status, _, body) = http_raw(
            addr,
            "POST",
            "/register",
            public_host,
            &[("Content-Type", "application/json")],
            &reg_body,
        )
        .await;
        assert_eq!(status, 201);
        let reg: Value = serde_json::from_str(&body).unwrap();
        let client_id = reg["client_id"].as_str().unwrap().to_owned();

        // 7. Invalid client_id on GET /authorize -> 400 without Location
        let (status, head, _) = http_raw(
            addr,
            "GET",
            "/authorize?response_type=code&client_id=bad&redirect_uri=https://evil.example/cb",
            public_host,
            &[],
            "",
        )
        .await;
        assert_eq!(status, 400);
        assert!(header_value(&head, "location").is_none());

        // 8. Valid GET /authorize
        let verifier = "abcdefghijklmnopqrstuvwxyz0123456789ABCDEFGH";
        let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
        let auth_path = format!(
            "/authorize?response_type=code&client_id={}&redirect_uri={}&code_challenge={}&code_challenge_method=S256&state={}&resource={}",
            utf8_percent_encode(&client_id, NON_ALPHANUMERIC),
            utf8_percent_encode(redirect_uri, NON_ALPHANUMERIC),
            challenge,
            utf8_percent_encode("st&1=2", NON_ALPHANUMERIC),
            utf8_percent_encode("https://my-mac.tailnet.ts.net/mcp", NON_ALPHANUMERIC),
        );
        let (status, head, html) = http_raw(addr, "GET", &auth_path, public_host, &[], "").await;
        assert_eq!(status, 200);
        assert!(html.contains("gemini.google.com"));
        assert!(
            !html.contains("docs"),
            "Folder names must not leak before auth"
        );
        let csp = header_value(&head, "content-security-policy").unwrap();
        assert!(csp.contains("frame-ancestors 'none'"));
        assert!(csp.contains("form-action 'self' https:"));

        // Extract csrf value from HTML
        let marker = "name=\"csrf\" value=\"";
        let start = html.find(marker).unwrap() + marker.len();
        let end = html[start..].find('"').unwrap() + start;
        let csrf = &html[start..end];

        // 9. POST /authorize with wrong passcode -> 403
        let bad_form = format!(
            "csrf={}&passcode=WRONG-CODE",
            utf8_percent_encode(csrf, NON_ALPHANUMERIC)
        );
        let (status, _, _) = http_raw(
            addr,
            "POST",
            "/authorize",
            public_host,
            &[("Content-Type", "application/x-www-form-urlencoded")],
            &bad_form,
        )
        .await;
        assert_eq!(status, 403);

        // 10. POST /authorize with right passcode -> 303 redirect with code & state
        let good_form = format!(
            "csrf={}&passcode=abcd-2345",
            utf8_percent_encode(csrf, NON_ALPHANUMERIC)
        );
        let (status, head, _) = http_raw(
            addr,
            "POST",
            "/authorize",
            public_host,
            &[("Content-Type", "application/x-www-form-urlencoded")],
            &good_form,
        )
        .await;
        assert_eq!(status, 303);
        let loc = header_value(&head, "location").unwrap();
        assert!(loc.starts_with("https://gemini.google.com/oauth/callback?from=test&code="));
        assert!(loc.ends_with("&state=st%261%3D2"));
        let code_start = loc.find("&code=").unwrap() + 6;
        let code_end = loc.find("&state=").unwrap();
        let code = percent_encoding::percent_decode_str(&loc[code_start..code_end])
            .decode_utf8()
            .unwrap()
            .into_owned();

        // 11. POST /token with wrong verifier -> 400
        let wrong_tok_form = format!(
            "grant_type=authorization_code&code={}&redirect_uri={}&client_id={}&code_verifier={}",
            utf8_percent_encode(&code, NON_ALPHANUMERIC),
            utf8_percent_encode(redirect_uri, NON_ALPHANUMERIC),
            utf8_percent_encode(&client_id, NON_ALPHANUMERIC),
            "zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz",
        );
        let (status, _, _) = http_raw(
            addr,
            "POST",
            "/token",
            public_host,
            &[("Content-Type", "application/x-www-form-urlencoded")],
            &wrong_tok_form,
        )
        .await;
        assert_eq!(status, 400);

        // 11b. POST /token with wrong client_id -> 400
        let wrong_cid_form = format!(
            "grant_type=authorization_code&code={}&redirect_uri={}&client_id=forged-client&code_verifier={}",
            utf8_percent_encode(&code, NON_ALPHANUMERIC),
            utf8_percent_encode(redirect_uri, NON_ALPHANUMERIC),
            verifier,
        );
        let (status, _, _) = http_raw(
            addr,
            "POST",
            "/token",
            public_host,
            &[("Content-Type", "application/x-www-form-urlencoded")],
            &wrong_cid_form,
        )
        .await;
        assert_eq!(status, 400);

        // 12. POST /token with valid verifier -> 200
        let tok_form = format!(
            "grant_type=authorization_code&code={}&redirect_uri={}&client_id={}&code_verifier={}",
            utf8_percent_encode(&code, NON_ALPHANUMERIC),
            utf8_percent_encode(redirect_uri, NON_ALPHANUMERIC),
            utf8_percent_encode(&client_id, NON_ALPHANUMERIC),
            verifier,
        );
        let (status, _, body) = http_raw(
            addr,
            "POST",
            "/token",
            public_host,
            &[("Content-Type", "application/x-www-form-urlencoded")],
            &tok_form,
        )
        .await;
        assert_eq!(status, 200, "{body}");
        let tok: Value = serde_json::from_str(&body).unwrap();
        let access_token = tok["access_token"].as_str().unwrap().to_owned();
        let refresh_token = tok["refresh_token"].as_str().unwrap().to_owned();
        assert_eq!(tok["expires_in"], 3600);
        assert_eq!(tok["scope"], "files:read");

        // 13. Replay of authorization_code -> 400
        let (status, _, _) = http_raw(
            addr,
            "POST",
            "/token",
            public_host,
            &[("Content-Type", "application/x-www-form-urlencoded")],
            &tok_form,
        )
        .await;
        assert_eq!(status, 400);

        // 14. Host header DNS rebinding protection: evil host -> 403
        let auth_hdr = format!("Bearer {access_token}");
        let init_req = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-11-25",
                "capabilities": {},
                "clientInfo": {"name": "test", "version": "1.0"}
            }
        })
        .to_string();
        let (status, _, _) = http_raw(
            addr,
            "POST",
            "/mcp",
            "evil.example",
            &[
                ("Authorization", &auth_hdr),
                ("Content-Type", "application/json"),
                ("Accept", "application/json, text/event-stream"),
            ],
            &init_req,
        )
        .await;
        assert_eq!(status, 403);

        // 15. MCP initialize + tools/list + list_roots + read_text_file via public Host
        let (status, _, body) = http_raw(
            addr,
            "POST",
            "/mcp",
            public_host,
            &[
                ("Authorization", &auth_hdr),
                ("Content-Type", "application/json"),
                ("Accept", "application/json, text/event-stream"),
            ],
            &init_req,
        )
        .await;
        assert_eq!(status, 200, "{body}");
        let init_resp: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(
            init_resp["result"]["serverInfo"]["name"],
            "gemini-local-mcp"
        );

        let read_req = json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "read_text_file",
                "arguments": { "root": "docs", "path": "hello.txt" }
            }
        })
        .to_string();
        let (status, _, body) = http_raw(
            addr,
            "POST",
            "/mcp",
            public_host,
            &[
                ("Authorization", &auth_hdr),
                ("Content-Type", "application/json"),
                ("Accept", "application/json, text/event-stream"),
            ],
            &read_req,
        )
        .await;
        assert_eq!(status, 200, "{body}");
        assert!(body.contains("Привет Gemini MCP"), "{body}");

        // 15b. tools/list via Streamable HTTP
        let tools_req = json!({
            "jsonrpc": "2.0",
            "id": 21,
            "method": "tools/list",
            "params": {}
        })
        .to_string();
        let (status, _, body) = http_raw(
            addr,
            "POST",
            "/mcp",
            public_host,
            &[
                ("Authorization", &auth_hdr),
                ("Content-Type", "application/json"),
                ("Accept", "application/json, text/event-stream"),
            ],
            &tools_req,
        )
        .await;
        assert_eq!(status, 200, "{body}");
        assert!(body.contains("read_document"), "{body}");

        // 15c. rmcp 3.5.0 strictly requires Accept: application/json, text/event-stream per spec
        let (json_only_status, _, _) = http_raw(
            addr,
            "POST",
            "/mcp",
            public_host,
            &[
                ("Authorization", &auth_hdr),
                ("Content-Type", "application/json"),
                ("Accept", "application/json"),
            ],
            &read_req,
        )
        .await;
        assert_eq!(json_only_status, 406);

        // 15d. Oversized POST /mcp (> 1 MiB) -> 413 Payload Too Large
        let huge_mcp = format!(
            "{{\"jsonrpc\":\"2.0\",\"id\":99,\"method\":\"{}\"}}",
            "x".repeat(MCP_BODY_LIMIT + 64)
        );
        let (oversized_status, _, _) = http_raw(
            addr,
            "POST",
            "/mcp",
            public_host,
            &[
                ("Authorization", &auth_hdr),
                ("Content-Type", "application/json"),
                ("Accept", "application/json, text/event-stream"),
            ],
            &huge_mcp,
        )
        .await;
        assert_eq!(oversized_status, 413);

        // 15e. Long client_id (multiple long redirect_uris) completes OAuth without hitting MAX_TOKEN_LEN
        let long_ru1 = format!("https://gemini.google.com/cb/{}", "a".repeat(900));
        let long_ru2 = format!("https://gemini.google.com/cb/{}", "b".repeat(900));
        let long_reg = json!({
            "redirect_uris": [long_ru1, long_ru2],
            "token_endpoint_auth_method": "none"
        })
        .to_string();
        let (status, _, body) = http_raw(
            addr,
            "POST",
            "/register",
            public_host,
            &[("Content-Type", "application/json")],
            &long_reg,
        )
        .await;
        assert_eq!(status, 201, "{body}");
        let long_cid = serde_json::from_str::<Value>(&body).unwrap()["client_id"]
            .as_str()
            .unwrap()
            .to_owned();
        assert!(long_cid.len() > 2000);
        let long_auth_path = format!(
            "/authorize?response_type=code&client_id={}&redirect_uri={}&code_challenge={}&code_challenge_method=S256",
            utf8_percent_encode(&long_cid, NON_ALPHANUMERIC),
            utf8_percent_encode(&long_ru1, NON_ALPHANUMERIC),
            challenge,
        );
        let (status, _, long_html) =
            http_raw(addr, "GET", &long_auth_path, public_host, &[], "").await;
        assert_eq!(status, 200);
        let lstart = long_html.find(marker).unwrap() + marker.len();
        let lend = long_html[lstart..].find('"').unwrap() + lstart;
        let long_csrf = &long_html[lstart..lend];
        let (status, head, _) = http_raw(
            addr,
            "POST",
            "/authorize",
            public_host,
            &[("Content-Type", "application/x-www-form-urlencoded")],
            &format!(
                "csrf={}&passcode=ABCD-2345",
                utf8_percent_encode(long_csrf, NON_ALPHANUMERIC)
            ),
        )
        .await;
        assert_eq!(status, 303);
        let long_loc = header_value(&head, "location").unwrap();
        let long_code =
            percent_encoding::percent_decode_str(long_loc.split_once("?code=").unwrap().1)
                .decode_utf8()
                .unwrap()
                .into_owned();
        let (status, _, body) = http_raw(
            addr,
            "POST",
            "/token",
            public_host,
            &[("Content-Type", "application/x-www-form-urlencoded")],
            &format!(
                "grant_type=authorization_code&code={}&redirect_uri={}&client_id={}&code_verifier={}",
                utf8_percent_encode(&long_code, NON_ALPHANUMERIC),
                utf8_percent_encode(&long_ru1, NON_ALPHANUMERIC),
                utf8_percent_encode(&long_cid, NON_ALPHANUMERIC),
                verifier,
            ),
        )
        .await;
        assert_eq!(status, 200, "{body}");
        assert!(
            serde_json::from_str::<Value>(&body).unwrap()["access_token"]
                .as_str()
                .unwrap()
                .len()
                < 512,
            "Access token must stay compact even for long client_id"
        );

        // 16. Refresh token flow
        let refresh_form = format!(
            "grant_type=refresh_token&refresh_token={}&client_id={}",
            utf8_percent_encode(&refresh_token, NON_ALPHANUMERIC),
            utf8_percent_encode(&client_id, NON_ALPHANUMERIC),
        );
        let (status, _, body) = http_raw(
            addr,
            "POST",
            "/token",
            public_host,
            &[("Content-Type", "application/x-www-form-urlencoded")],
            &refresh_form,
        )
        .await;
        assert_eq!(status, 200, "{body}");
        let refreshed: Value = serde_json::from_str(&body).unwrap();
        let new_auth = format!("Bearer {}", refreshed["access_token"].as_str().unwrap());
        let list_req = json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": { "name": "list_roots", "arguments": {} }
        })
        .to_string();
        let (status, _, body) = http_raw(
            addr,
            "POST",
            "/mcp",
            public_host,
            &[
                ("Authorization", &new_auth),
                ("Content-Type", "application/json"),
                ("Accept", "application/json, text/event-stream"),
            ],
            &list_req,
        )
        .await;
        assert_eq!(status, 200, "{body}");
        assert!(body.contains("docs"), "{body}");

        handle.abort();
    }
}
