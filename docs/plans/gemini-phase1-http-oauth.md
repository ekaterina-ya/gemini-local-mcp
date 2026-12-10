# План Этапа 1: MCP Streamable HTTP + Stateless OAuth 2.1 (PKCE)

## Дорожная карта форка (контекст)
- **Этап 1 (этот план):** `serve-http` — локальный HTTP MCP-сервер + stateless OAuth 2.1 (PKCE) + автотесты + живая проверка с `gemini.google.com`.
- **Этап 2:** Переделка `connection.rs`, `vault.rs`, `service.rs` (Seatbelt + `launchctl`/`schtasks`), `tray.rs` под Gemini.
- **Этап 3:** Удаление `tunnel-client` из установщиков и скриптов упаковки, брендинг/изоляция идентификаторов форка, `README.md` и финальные проверки дистрибутива.

---

## Цель Этапа 1

Добавить подкоманду `local-files serve-http`, которая поднимает на `127.0.0.1:<port>` read-only MCP-сервер по протоколу **Streamable HTTP**, защищённый **OAuth 2.1 + PKCE**, чтобы проверить реальную работу с `gemini.google.com` через `tailscale funnel` / `cloudflared` до переделки GUI и установщиков.

### Что явно НЕ входит в Этап 1
- Правки `tray.rs`, `connection.rs`, `service.rs`, `vault.rs`, `installer.rs`, `installer_windows.rs`, `scripts/*`.
- Любые изменения в парсерах и файловом слое (`filesystem.rs`, `documents.rs`, `pdf*.rs`, `docx.rs`, `sheets.rs`, `email.rs`, `msg.rs`, `archive.rs`, `imaging.rs`, `text.rs`, `walk.rs`, `cursor.rs`, `doc_search.rs`).
- Seatbelt-обёртка для `serve-http` (делается в Этапе 2 внутри `service.rs`).
- Изменение поведения `local-files serve` (stdio) — обратная совместимость с `npm run check` сохраняется полностью.
- `/.well-known/openid-configuration` и CORS-заголовки (клиент Gemini ходит server-to-server; лишний CORS ослабит безопасность).

---

## Затрагиваемые файлы

### 1. `Cargo.toml` (+ `Cargo.lock`)
Минимальное расширение зависимостей:
- `rmcp`: добавить фичу `"transport-streamable-http-server"` (сохраняя `"server"` и `"transport-io"`).
- `axum = { version = "0.8", default-features = false, features = ["tokio", "http1", "json", "form", "query"] }`.
- `tokio`: добавить фичи `"net"`, `"signal"`.
- `sha2 = "0.10"`: перенести из `[target.'cfg(target_os = "windows")'.dependencies]` в общие `[dependencies]`.
- `getrandom = "0.4"` (уже присутствует в `Cargo.lock` как `0.4.3`).

Никаких БД, `reqwest`, `rustls`, `jsonwebtoken` или `tower-http`.

### 2. `native/mcp.rs`
Минимальное изменение:
- Сделать `Server` и конструктор `Server::new(config: PathBuf) -> Self` доступными внутри крейта (`pub(crate)`).
- Инструкции `get_info()` в Этапе 1 не переписываем (сначала проверим поведение живого `gemini.google.com` на текущих ответах `text` / `image` / `resource`).

### 3. `native/oauth.rs` (~300–350 строк)
Stateless OAuth 2.1 + PKCE без записи на диск и без доступа к `folders.json`:

- **Криптография и токены:**
  - `hmac_sha256(key, msg)` (~15 строк поверх `sha2::Sha256`) + constant-time сравнение `ct_eq`.
  - Формат токенов: `<b64url(json)>.<b64url(hmac_sha256(master_secret, kind + "." + b64url(json)))>`.
  - Максимальная длина любого входящего токена: **4096 байт** (проверяется до декодирования и JSON-парсинга).
  - Строгое разделение доменов `kind`: `"client"`, `"csrf"`, `"code"`, `"access"`, `"refresh"` (подпись одного вида никогда не валидна для другого).
  - Безопасное получение unix timestamp (ошибка `SystemTime::duration_since` возвращает внутреннюю ошибку, без паник).

- **Конфигурация `OAuthConfig` и секреты:**
  - `public_url`: строго `https://<host>[:<port>]` с опциональным завершающим `/` (срезается при нормализации). **Запрещены** path (кроме `/`), query, fragment, userinfo (`@`), пробелы, управляющие символы; host обязателен и непуст. Из `public_url` извлекается `public_host` (с портом, если указан, и без порта) для `allowed_hosts` в `rmcp`.
  - `master_secret: [u8; 32]`: если задан `LOCAL_FILES_OAUTH_SECRET` — должен быть ровно 64 hex-символа (иначе ошибка старта); если не задан — генерируется через `getrandom`. **`master_secret` никогда не логируется.**
  - `passcode`:
    - При автогенерации: 8 криптографически случайных символов из недвусмысленного Base32-алфавита `23456789ABCDEFGHJKLMNPQRSTUVWXYZ` (40 бит энтропии), отображается как `XXXX-XXXX` и печатается в `stderr` **только** при автогенерации.
    - При передаче через `LOCAL_FILES_PASSCODE`: обязан содержать не менее 8 значимых символов (без управляющих символов), в `stderr` **не печатается**.
    - Сравнение: нормализация ASCII uppercase + удаление `-` и пробелов (одинаково для эталона и ввода), затем `ct_eq`.

- **Валидация `scope` и `resource` (RFC 8707):**
  - Поддерживаемый scope один: `"files:read"`. Если `scope` отсутствует или пустой — по умолчанию `"files:read"`; если передан любой другой scope (или несколько, содержащие неизвестный) — ошибка `invalid_scope`.
  - Если передан `resource` в `/authorize` или `/token` — принимаются только `<public_url>/mcp` и `<public_url>` (после снятия завершающего `/`); иначе `invalid_target`. В `access_token` всегда записывается `aud = "<public_url>/mcp"`.

- **Формат ошибок OAuth (`POST /token`, `POST /register`):**
  - Стандарт RFC 6749 §5.2: `400 Bad Request`, `Content-Type: application/json`, `Cache-Control: no-store`, тело `{"error": "...", "error_description": "..."}`.

- **Эндпоинты (на OAuth POST-маршрутах явный `DefaultBodyLimit::max(8 * 1024)`):**
  1. `GET /.well-known/oauth-protected-resource` и `GET /.well-known/oauth-protected-resource/mcp` (RFC 9728):
     ```json
     {
       "resource": "<public_url>/mcp",
       "authorization_servers": ["<public_url>"],
       "scopes_supported": ["files:read"],
       "bearer_methods_supported": ["header"]
     }
     ```
  2. `GET /.well-known/oauth-authorization-server` (RFC 8414):
     `issuer`, `authorization_endpoint` (`<public_url>/authorize`), `token_endpoint` (`<public_url>/token`), `registration_endpoint` (`<public_url>/register`), `response_types_supported: ["code"]`, `grant_types_supported: ["authorization_code", "refresh_token"]`, `token_endpoint_auth_methods_supported: ["none"]`, `code_challenge_methods_supported: ["S256"]`, `scopes_supported: ["files:read"]`.
  3. `POST /register` (RFC 7591):
     - Если передан `token_endpoint_auth_method` и он не `"none"` → `400 invalid_client_metadata`.
     - Валидирует `redirect_uris`: 1..=8 URI, каждый ≤ 2048 байт, строго `https://`, непустой валидный host, без userinfo (`@` в authority), без пробелов, управляющих символов и `#`.
     - Возвращает `201 Created` (`Cache-Control: no-store`) с `client_id` (signed `"client"` token), `redirect_uris`, `grant_types: ["authorization_code", "refresh_token"]`, `response_types: ["code"]`, `token_endpoint_auth_method: "none"`.
  4. `GET /authorize`:
     - Валидирует `response_type=code`, `client_id` (подпись `"client"`), точное совпадение `redirect_uri` со списком в `client_id`, `code_challenge_method=S256`, `code_challenge` (43..=128 base64url символов), `scope`, опциональный `resource`, опциональный `state` (≤ 512 байт, без управляющих символов `\r`/`\n`).
     - **Правило OAuth 2.1:** при невалидном `client_id` или несовпадающем `redirect_uri` **никогда не редиректить** — возвращать `400 Bad Request` напрямую.
     - **Никаких имён папок до авторизации** (исключаем утечку информации через публичный DCR).
     - Рендерит минимальную HTML-страницу (`Cache-Control: no-store`, `X-Frame-Options: DENY`, `Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'`) с HTML-экранированным (`&`, `<`, `>`, `"`, `'`) целевым хостом `redirect_uri` (антифишинг) и формой всего из **двух полей**: скрытый signed `"csrf"` токен (TTL 600 с, содержащий внутри все проверенные OAuth-параметры) + поле ввода `passcode`.
  5. `POST /authorize` (`application/x-www-form-urlencoded`):
     - Читает **только** `csrf` и `passcode` (все OAuth-параметры берутся исключительно из проверенного `"csrf"` токена).
     - Проверяет rate-limit в RAM (макс. 5 неудачных попыток за 60 с → `429 Too Many Requests`) и `passcode` через `ct_eq`.
     - При успехе строит `Location` безопасно: использует `?` или `&` в зависимости от наличия `?` в `redirect_uri`, URL-кодирует `code` и `state` через `percent-encoding`, не добавляет `state` если он отсутствовал, и возвращает `303 See Other` (`Cache-Control: no-store`). `code` имеет TTL 120 с и случайный `jti` (128 бит).
  6. `POST /token` (`application/x-www-form-urlencoded`, `Cache-Control: no-store`):
     - `grant_type=authorization_code`: проверяет подпись `"code"`, TTL, `client_id`, `redirect_uri`, `resource` (если был), `code_verifier` по RFC 7636 §4.1 (длина `43..=128`, символы `[A-Za-z0-9\-._~]`) и `ct_eq` для `base64url(SHA256(code_verifier)) == code_challenge`.
       - Одноразовость `jti`: in-memory `HashMap<String, u64>` (`used_codes`, лимит 1024 записи). Сначала чистит истёкшие; если `jti` уже использован ИЛИ таблица всё равно заполнена — **fail-closed** (`400 invalid_grant`, без вытеснения активных записей).
       - Ответ `200 OK`: `access_token`, `token_type: "Bearer"`, `expires_in: 3600`, `refresh_token`, `scope: "files:read"`.
     - `grant_type=refresh_token`: проверяет подпись `"refresh"`, TTL (30 дней), `client_id`, опциональный `resource` → выдаёт новую пару `access_token` (`expires_in: 3600`) + `refresh_token` + `scope: "files:read"`.
- **Middleware `require_bearer`:**
  - Защищает **все** HTTP-методы на `/mcp` (`POST`, `GET`, `DELETE` и т.д.).
  - Проверяет `Authorization: Bearer <token>`, длину ≤ 4096, подпись `"access"`, TTL и `aud == "<public_url>/mcp"`.
  - При отсутствии токена → `401` + `WWW-Authenticate: Bearer resource_metadata="<public_url>/.well-known/oauth-protected-resource/mcp", scope="files:read"`.
  - При невалидном/просроченном токене → `401` + `WWW-Authenticate: Bearer error="invalid_token", resource_metadata="<public_url>/.well-known/oauth-protected-resource/mcp", scope="files:read"`.

### 4. `native/http.rs` (~120–150 строк)
- На старте вызывает `Config::load(&config)?` (fail-fast на битом конфиге, как в `native/mcp.rs`).
- Создаёт **`let server = mcp::Server::new(config);` один раз** и передаёт `move || Ok(server.clone())` в `StreamableHttpService::new(...)`, чтобы **все** HTTP-запросы разделяли один общий `Arc<Semaphore(1)>`.
- Настраивает `StreamableHttpServerConfig` (в `rmcp 3.5.0`: `legacy_session_mode: false`, `json_response: true`, и **обязательно** `allowed_hosts` с хостом из `public_url` + `localhost` / `127.0.0.1` / `::1`, чтобы DNS rebinding protection не отклонял трафик из туннеля с `403`).
- Собирает `axum::Router`:
  - `GET /healthz` → `200 OK` `{"ok":true}`
  - маршруты `oauth::router(oauth_state)` с явным `DefaultBodyLimit::max(8 * 1024)`
  - `/mcp` → `StreamableHttpService` под `oauth::require_bearer` и `DefaultBodyLimit::max(1024 * 1024)`.
- Биндится строго на `SocketAddr::from(([127, 0, 0, 1], port))` (по умолчанию `8787`).
- Однопоточный `tokio` runtime (`new_current_thread`, `max_blocking_threads(2)`) с graceful shutdown по `Ctrl-C`/SIGTERM.

### 5. `native/main.rs`
- Подключить `mod http; mod oauth;`.
- Добавить подкоманду `serve-http` со **строгим** разбором аргументов (ошибка на неизвестный флаг, пропущенное значение или невалидный `--port` / `0`):
  `local-files serve-http --public-url <HTTPS_URL> [--port <PORT>] [--config <PATH>]`
- Старые подкоманды (`tray`, `serve`, `worker`, `background`, `init`, `check`, `status`) не менять.

---

## Критерии приёмки и тесты Этапа 1

1. **Unit-тесты (`native/oauth.rs`):**
   - Подпись и проверка токенов, разделение доменов (`client`/`refresh`/`csrf` не принимаются как `access`), отклонение токена > 4096 байт.
   - Истечение TTL для `code`, `access`, `refresh`, `csrf`.
   - PKCE S256: верный `code_verifier`, неверный `code_verifier`, невалидный формат (< 43 символов / недопустимые символы).
   - Replay-защита `authorization_code` (`jti`) + fail-closed при переполнении `used_codes`.
   - Подмена `client_id` / `redirect_uri` при обмене кода в `/token`.
   - Валидация `public_url` (отклонение `http://`, path `/foo`, `?q`, `@`) и `redirect_uris` (отклонение `http://`, пустого host, `@`, пробелов, `#`, > 2048 байт).
   - `GET /authorize`: отсутствие `Location` (`400`) при невалидном `client_id`/`redirect_uri`; HTML-экранирование `<script>"'&`; отсутствие утечки имён папок.
   - `POST /authorize`: `redirect_uri` с уже существующим `?foo=bar`, спецсимволы в `state`, отсутствие `state`, отклонение поддельного `csrf`, rate-limit (`429`).
   - Валидация `resource` (RFC 8707) и `scope`.
   - Валидация env `LOCAL_FILES_OAUTH_SECRET` и `LOCAL_FILES_PASSCODE`.
   - Ротация `master_secret` мгновенно инвалидирует выданные токены.
2. **Интеграционный тест (`native/http.rs`, локально на `127.0.0.1:0`):**
   - `GET /healthz` → `200`.
   - `POST /mcp`, `GET /mcp`, `DELETE /mcp` без токена → `401` + корректный `WWW-Authenticate`.
   - Просроченный/подделанный Bearer → `401` с `error="invalid_token"`.
   - `POST /mcp` с `Host: <public_host>` → `200`; с чужим `Host: evil.example` → `403`.
   - Отклонение тела > 8 KiB на OAuth-эндпоинтах (`413`).
   - Полный end-to-end OAuth 2.1 + PKCE flow (`/.well-known/oauth-protected-resource/mcp` → `/.well-known/oauth-authorization-server` → `POST /register` → `GET /authorize` → `POST /authorize` → `POST /token` с проверкой `expires_in` и `scope` → `POST /mcp`: `initialize`, `tools/list`, `tools/call` `list_roots` и `read_text_file`, включая проверку заголовка `Accept: application/json`).
   - Обновление токена через `refresh_token` и успешный вызов `/mcp` новым токеном.
3. **Проверки качества:**
   - `cargo fmt --check`
   - `cargo clippy --locked --all-targets -- -D warnings`
   - `cargo test --locked`
   - `npm run check` (stdio-режим не сломан)
