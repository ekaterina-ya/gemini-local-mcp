# План Этапа 2: Десктопный трей, фоновая служба (Seatbelt / schtasks) и хранилище секретов

## Цель Этапа 2

Перевести десктопную обвязку (`config.rs`, `connection.rs`, `vault.rs`, `service.rs`, `tray.rs`, `nickname_dialog.rs`, `mcp.rs`, `oauth.rs`, `http.rs`, `main.rs`) с OpenAI `tunnel-client` на наш собственный `serve-http` + OAuth 2.1, полностью изолировав форк от оригинального `Strigov Local MCP` и сохранив macOS Seatbelt-песочницу.

### Что явно НЕ входит в Этап 2
- Установщики (`native/installer.rs`, `native/installer_windows.rs`), скрипты упаковки (`scripts/*`), `README.md` и `docs/` — это **Этап 3**.
- Ядро парсеров и файловый слой (`filesystem.rs`, `documents.rs`, `pdf*.rs`, `docx.rs`, `sheets.rs`, `email.rs`, `msg.rs`, `archive.rs`, `imaging.rs`, `text.rs`, `walk.rs`, `cursor.rs`, `doc_search.rs`).
- Удаление подкоманды `serve` / `worker` (остаются для совместимости с существующими stdio-тестами).

---

## Архитектурные решения Этапа 2 (минимум кода, без оверинжиниринга)

1. **Изоляция от оригинального `Strigov Local MCP`** (можно держать оба приложения на одном ПК):
   - Каталог данных (`native/config.rs`):
     - macOS: `~/Library/Application Support/Local Files Gemini`
     - Windows: `%LOCALAPPDATA%\Local Files Gemini`
     - Linux/other: `$XDG_DATA_HOME/local-files-gemini`
   - Keychain / Credential Manager (`native/vault.rs`): `SERVICE = "app.localfiles.gemini.oauth"`.
   - Фоновая служба (`native/service.rs`):
     - macOS LaunchAgent: `app.localfiles.gemini.server`
     - Windows Scheduled Task: `Local Files Gemini MCP`

2. **Разделение ключей OAuth (по итогам живого теста Gemini):**
   - `OAuthState` принимает два 32-байтных ключа:
     - `registration_secret: [u8; 32]` — подписывает **только** `client_id` (DCR). Меняется только при полном отключении подключения.
     - `token_secret: [u8; 32]` — подписывает `csrf`, `code`, `access`, `refresh`. Ротируется пунктом «Сбросить сессии и сменить код…» в трее: все выданные токены мгновенно инвалидируются, а закешированный Gemini `client_id` остаётся валидным.
   - Для ручного CLI-запуска `serve-http` без `--secrets-stdin` поведение Этапа 1 сохраняется (`LOCAL_FILES_OAUTH_SECRET` разделяется доменами `sha256("reg:" || master)` и `sha256("tok:" || master)`).

3. **Запуск фонового сервера по платформам (без сирот и утечек секретов):**
   - **macOS (`service::background`):**
     - Читает `Connection` и `vault::load_secrets`.
     - Создаёт анонимный `pipe()` (`libc::pipe`), немедленно выставляет `FD_CLOEXEC` на **оба** дескриптора (`read_fd` и `write_fd`) и оборачивает оба в `std::os::fd::OwnedFd` (исключает утечку fd в дочерний процесс).
     - Записывает компактный JSON `StoredSecrets` (~220 байт, ≪ `PIPE_BUF`) в `write_fd` и закрывает `write_fd`.
     - Запускает через `command.exec()` (заменяя текущий процесс, без родительского wrapper и сирот) с `command.env_clear()` и минимальным белым списком (`HOME`, `TMPDIR`, `PATH = "/usr/bin:/bin:/usr/sbin:/sbin"`):
       ```sh
       /usr/bin/sandbox-exec -p '(version 1) (allow default) (deny file-write*) (deny process-fork) (deny network*) (allow network-bind (local ip "localhost:<port>")) (allow network-inbound (local ip "localhost:<port>"))' <exe> serve-http --config <folders> --public-url <url> --port <port> --secrets-stdin
       ```
     - `Stdio::from(read_fd)` передаёт read-end на `stdin` (fd 0); исходный `read_fd` закрывается ядром при `exec` благодаря `FD_CLOEXEC`.
   - **Windows (`service::background`):**
     - На Windows нет `sandbox-exec`, а `local-files.exe` уже имеет `windows_subsystem = "windows"`.
     - Запускает HTTP-сервер **in-process** через `http::serve_with_oauth(folders, oauth, conn.port)` (при ошибке пишет диагностику без секретов в `logs/server.stderr.log`).
     - Плюс: `schtasks /End` гарантированно завершает сам сервер и освобождает порт — нет процессов-сирот и старых токенов в памяти, не нужны pipe/stdin и Win32 Job Objects.
   - **Прочие ОС (`#[cfg(not(any(target_os = "macos", target_os = "windows")))]`):**
     - `service::background` возвращает `anyhow::bail!("Background service requires macOS or Windows")` (аналогично `service::control`).

---

## Затрагиваемые файлы

### 1. `native/config.rs`
- Сменить имя каталога данных (`Local Files Gemini` / `local-files-gemini`).

### 2. `native/oauth.rs` + `native/http.rs`
- `OAuthState::new` принимает `registration_secret: [u8; 32]`, `token_secret: [u8; 32]`, `passcode: &str`.
- `"client"` подписывается/проверяется `registration_secret`; `"csrf"`, `"code"`, `"access"`, `"refresh"` — `token_secret`.
- `OAuthState::from_secrets_json(public_url: &str, bytes: &[u8])` и `OAuthState::from_stdin(public_url: &str)` (читает до 4 KiB из `stdin`): все ошибки парсинга/валидации заворачиваются в статические сообщения без фрагментов входа, чтобы секреты никогда не попали в `stderr`-логи; ничего из секретов в `stderr` не выводится.
- `OAuthState::from_env` выводит оба ключа через `sha256("reg:" || master)` и `sha256("tok:" || master)`.
- `http.rs`:
  - `GET /healthz` возвращает `{"ok": true, "service": "gemini-local-mcp"}` (обратно совместимо с Этапом 1, защищает от ложноположительного healthcheck чужого локального сервиса).
  - Выделить `pub(crate) fn serve_with_oauth(config: PathBuf, oauth: Arc<OAuthState>, port: u16, generated_passcode: Option<String>) -> Result<()>` (используется и `http::serve`, и Windows `service::background`).
  - `http::serve(config, public_url, port, secrets_stdin)` поддерживает `--secrets-stdin`.

### 3. `native/vault.rs`
- Сменить `SERVICE` на `"app.localfiles.gemini.oauth"`.
- Обновить текст ошибки `vault::validate` (убрать упоминание OpenAI Platform).
- Добавить симметричные заглушки `set` и `delete` (с `bail!`) под `#[cfg(not(any(target_os = "macos", all(target_os = "windows", feature = "desktop"))))]`, чтобы `--no-default-features` и Linux собирались чисто с `-D warnings`.
- Добавить `StoredSecrets` (`#[serde(deny_unknown_fields)]`, `version: u32` = 1, `registration_secret: String`, `token_secret: String`, `passcode: String`), методы `generate()`, `rotate_sessions(&self)` (меняет только `token_secret` и `passcode`), `validate()`, `to_compact_json()` (без `\n`, совместимо с `vault::validate`), `from_json(bytes)`, `save(account)`, `load(account)`.

### 4. `native/connection.rs`
- Константы:
  - `GEMINI_SETTINGS = "https://gemini.google.com"`
  - `TUNNEL_GUIDE = "https://tailscale.com/kb/1223/funnel"`
- `Connection` (`#[serde(deny_unknown_fields)]`):
  - `version: u32` (= 1)
  - `public_url: String` (валидируется через `oauth::validate_public_url`; `validate()` дополнительно требует, чтобы `public_url` не заканчивался на `/`)
  - `port: u16` (`1..=65535`, дефолт `8787`)
  - `credential_id: String`
- Методы: `new(public_url, port)`, `mcp_url()`, `health_url()`, `validate()`, `load(folders)`, `save(folders)`.
- Убрать `tunnel_id`, `validate_tunnel_id`, `tunnel_binary()`, `profile()`, `shell_word()`, тест `packaged_runtime_accepts_generated_profile_without_external_account`.
- Оставить `directory`, `path`, `atomic_write`, `command_word` (Windows).

### 5. `native/service.rs`
- `LABEL = "app.localfiles.gemini.server"` (macOS), `task = "Local Files Gemini MCP"` (Windows).
- Убрать мёртвые `Health.last_poll_unix`, `last_success()`, `fresh()`, `address()` (`health.url`).
- `Health` содержит `live`, `ready`, `connected`, `message` (совместимо с `status` CLI и `test/native.test.mjs`).
- `health(folders)`:
  - `Connection::load == Err(_)` → `connected: false`, «Не удалось прочитать настройки подключения».
  - `Connection::load == Ok(None)` → `connected: false`, «Подключение к Gemini не настроено».
  - Loopback HTTP `GET /healthz HTTP/1.0\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n` на `127.0.0.1:<conn.port>` (таймаут 600 мс, без TLS и shell).
  - При `200 OK` и JSON `val["ok"] == true && val["service"] == "gemini-local-mcp"` → `live: true, ready: true, connected: true`, сообщение `format!("Сервер запущен (127.0.0.1:{})", conn.port)`.
  - Иначе → `live: false, ready: false, connected: false`, сообщение «Сервер остановлен».
- `background(folders)`:
  - macOS: `seatbelt_policy(port)` + `pipe()` с `FD_CLOEXEC` на оба fd + `env_clear()` + `exec()`.
  - Windows: in-process `http::serve_with_oauth(...)` с логированием ошибок в `logs/server.stderr.log`.
  - Прочие ОС: `bail!`.
- `control(action, folders)`: убрать `connection::tunnel_binary()?` и `health.url`; сохранить `launchctl` (macOS) и `schtasks` XML без прав администратора (Windows).
- `disconnect(folders)`: `control("stop")`, удаление `connection.json`, удаление записи из `vault`, а также удаление LaunchAgent `.plist` (macOS) / `schtasks /Delete /F` (Windows), чтобы после отключения служба не стартовала после перезагрузки ОС.
- `open_url(url)`: валидация `url.starts_with("https://")` и отсутствие пробелов / управляющих символов перед передачей в `/usr/bin/open` / `explorer.exe` / `xdg-open`.
- `worker(folders)` оставить без изменений (используется stdio-тестами).

### 6. `native/tray.rs`, `native/nickname_dialog.rs`, `native/mcp.rs`, `native/main.rs`
- `native/tray.rs`:
  - Обновить названия (`Gemini Local MCP` / `Gemini`).
  - Подменю **«Подключение Gemini»**:
    - Если настроено: неактивные строки `MCP: <public_url>/mcp` и `Порт: 127.0.0.1:<port>`.
    - `setup` — «Настроить URL и порт…»: ввод `Public URL` и `Порт` (дефолт `8787`). Если секретов нет (новый запуск или запись в Keychain/Credential Manager пропала) — генерирует `StoredSecrets` и сохраняет в `vault`. Сохраняет `Connection`, запускает/перезапускает сервис (`stop` → `save` → `start`), и **после** запуска показывает диалог с `MCP URL` и текущим кодом доступа.
    - `passcode` — «Показать код доступа…» (активен только если настроено; простой `Ok`-диалог с `MCP URL` и кодом из `vault`, без риска случайной ротации).
    - `rotate` — «Сбросить сессии и сменить код…» (активен только если настроено; отдельный `OkCancel`-диалог подтверждения; fail-closed порядок: `service::control("stop")` → `vault::save` нового `rotate_sessions()` → `service::control("start")` → показ нового кода).
    - `check_public` — «Проверить `/healthz` в браузере…» (активен только если настроено; открывает `conn.health_url()`).
    - `gemini` — «Открыть Gemini…» (`https://gemini.google.com`).
    - `tunnel_guide` — «Инструкция по туннелю (Tailscale)…» (`https://tailscale.com/kb/1223/funnel`).
    - `disconnect` — «Отключить подключение…» (активен только если настроено).
- `native/nickname_dialog.rs`: заменить `"ChatGPT"` → `"Gemini"` в двух строках описания.
- `native/mcp.rs`:
  - `serverInfo`: `name: "gemini-local-mcp"`, `title: "Gemini Local MCP"`, лог готовности `Gemini Local MCP Rust MCP ready (read-only)`.
  - `instructions`: убрать упоминания ChatGPT и `Allow file materialization?`; честно указать, что веб-чат Gemini сейчас не принимает MCP `image` и одностраничные PDF-ресурсы, поэтому при запросе к картинке/скану без текстового слоя нужно предложить пользователю прикрепить файл вручную.
- `native/main.rs`:
  - Обновить `version`/usage брендинг на `Gemini Local MCP`, добавить `[--secrets-stdin]` в usage и строгий парсер `parse_serve_http_args` (булев флаг `--secrets-stdin`).

---

## Критерии приёмки и тесты Этапа 2

1. **Unit-тесты (`native/oauth.rs`):**
   - Ротация `token_secret` при сохранении `registration_secret`: старые `access`/`refresh`/`code`/`csrf` отклоняются, но ранее выданный `client_id` остаётся валидным для нового `GET /authorize` и полного OAuth flow.
   - `OAuthState::from_secrets_json`: валидный JSON, неверная версия, битые hex-ключи, короткий passcode, превышение 4 KiB, статическое сообщение об ошибке (не содержит самих секретов).
2. **Unit-тесты (`native/vault.rs`, `native/connection.rs`, `native/service.rs`, `native/main.rs`):**
   - `StoredSecrets::generate()` и `rotate_sessions()`: сохраняют `registration_secret`, меняют `token_secret` и `passcode`, компактный JSON без `\n`, проходят `validate()`.
   - `Connection`: нормализация `public_url`, отклонение хвостового `/` в `validate()`, отклонение `port == 0`, `mcp_url()`/`health_url()`, сохранение/чтение `connection.json` без секретов.
   - `service::health`: реальный локальный тест с поднятым `http::build_router` на `127.0.0.1:<ephemeral_port>` → `connected: true`; подменённый локальный сервер, отдающий `{"ok":true}` без `"service":"gemini-local-mcp"` → `connected: false`; после остановки → `connected: false`.
   - `service::open_url`: отклонение `http://`, `file://`, `-a`, пробелов/переносов строк.
   - `parse_serve_http_args` с `--secrets-stdin` (в начале, середине, конце аргументов).
3. **Интеграционный тест macOS Seatbelt (`tests/seatbelt_http.rs`):**
   - Запускает реальный бинарник `CARGO_BIN_EXE_local-files` через `/usr/bin/sandbox-exec` с `seatbelt_policy(port)` и `serve-http --secrets-stdin`, проверяет `GET /healthz` → `200 {"ok":true,"service":"gemini-local-mcp"}` и `POST /mcp` без токена → `401`.
   - Отдельная проверка той же политики на запрет записи файла без `fork` (`/bin/sh -c ': > "$1"' _ <tmp>` → ненулевой код, файл не создан).
4. **Проверки качества (все обязательны по `AGENTS.md`):**
   - `cargo fmt --check`
   - `cargo clippy --locked --all-targets -- -D warnings`
   - `cargo clippy --locked --no-default-features --all-targets -- -D warnings`
   - `cargo test --locked --no-default-features`
   - `cargo test --locked` (обновив `serverInfo.name` в `http::tests` на `"gemini-local-mcp"`)
   - Проверка stdio MCP-режима (`npm run check`, либо при отсутствии Node ≥ 22 в локальной среде — расширенный stdio smoke-test `initialize` + `tools/list` + `list_roots` с фиксацией ограничения локального Node).
