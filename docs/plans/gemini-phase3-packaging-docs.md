# План Этапа 3: Установщики (macOS / Windows), упаковка без `tunnel-client` и документация для сообщества

## Цель Этапа 3

Подготовить форк **Gemini Local MCP** к публикации для сообщества: удалить остатки OpenAI `tunnel-client` из установщиков и скриптов упаковки, изолировать bundle/product ID от оригинального `Strigov Local MCP`, обновить скрипты верификации и документацию (`README.md`, `README.en.md`, `docs/distribution-readme*.txt`, `docs/technical-reference.md`), прогнать все проверки и собрать рабочий macOS `.dmg` установщик.

### Что явно НЕ входит в Этап 3
- Изменение ядра MCP/OAuth/HTTP/парсеров (всё проверено на Этапах 1–2).
- Пуш в GitHub (пользователь сам создаст форк на GitHub и запушит локальную ветку `gemini` после финальной проверки).
- Рефакторинг устаревших исследовательских скриптов из апстрима (`scripts/verify-cp1251.py`, `scripts/make-mcp-experiment.py`, `docs/reviews/*`, `docs/plans/2026-*`).

---

## Затрагиваемые файлы

### 1. Удалить (больше не нужны)
- `scripts/tunnel-client.lock.json`
- `scripts/fetch-tunnel-runtime.py`

### 2. Установщики (`native/installer.rs`, `native/installer_windows.rs`)
- **`native/installer.rs` (macOS + общий `main()`):**
  - Имя бандла: `Gemini Local MCP.app`, путь установки: `~/Applications/Gemini Local MCP.app`, бэкап: `Gemini Local MCP backup …`, stage prefix: `.gemini-local-mcp-install-`.
  - `verify()`: проверять `Contents/MacOS/local-files` + `codesign --verify --strict --deep` (без `Contents/Resources/tunnel-client`).
  - **Защита от перезаписи чужой/оригинальной папки (`install()`):** если `destination` уже существует (`symlink_metadata`):
    - отказать, если это симлинк или не директория;
    - если директория непуста — проверить `Contents/Info.plist`: разрешить обновление **только** если `CFBundleIdentifier == "app.localfiles.gemini.desktop"`; иначе отказать с понятной ошибкой, не трогая `destination` (защищает любые чужие папки и оригинальный `Strigov Local MCP.app`).
  - `stop()` и `launch()`: использовать LaunchAgent-метки `app.localfiles.gemini.tray` и `app.localfiles.gemini.server`, файл `app.localfiles.gemini.tray.plist`, `launchctl enable` на `app.localfiles.gemini.tray`, каталог логов `~/Library/Application Support/Local Files Gemini/logs`.
  - Убрать блок миграции старого `Local Files.app` (`app.localfiles.desktop`).
  - Обновить все тексты диалогов и ошибок (включая `launch()` и общий заголовок error-диалога в `main()`) под `Gemini Local MCP`.
  - Добавить unit-тест в `native/installer.rs` на отказ перезаписи чужого `.app`/каталога, обычного файла и симлинка.
- **`native/installer_windows.rs` (Windows):**
  - `PRODUCT = "app.localfiles.gemini.desktop"`, `EXECUTABLES = ["local-files.exe"]`.
  - Путь установки: `%LOCALAPPDATA%\Programs\Gemini Local MCP`, бэкап: `Gemini Local MCP backup …`, stage: `.gemini-local-mcp-install-`.
  - Обновить тексты (`BUSY` → «Остановите сервер…», диалоги установки) под `Gemini Local MCP`.
  - Обновить unit-тесты в `installer_windows.rs`: убрать `tunnel-client.exe` из фикстуры payload, **сохранив** проверки на отсутствующий файл (`licenses/NOTICE.txt` / `local-files.exe`) и подменённый файл (`local-files.exe`), а также обновить проверку текста ошибки `BUSY`.

### 3. Скрипты сборки, упаковки и верификации (`scripts/`, `test/`, `.github/`)
- `scripts/build-native.sh`: убрать `fetch-tunnel-runtime.py` и `RUNTIME_PLATFORM`; оставить проверку macOS (`Darwin`), `MACOSX_DEPLOYMENT_TARGET=13.0`, `--remap-path-prefix`, `cargo build --release --locked --bins` и `python3 scripts/package-macos.py`.
- `scripts/build-installer.sh`:
  - `IMAGE="dist/Gemini-Local-MCP-$VERSION-macos-$(uname -m).dmg"`, `-volname "Gemini Local MCP $VERSION"`.
  - Записывать в `.sha256` только basename (как в Windows): `(cd dist && shasum -a 256 "$(basename "$IMAGE")") > "$IMAGE.sha256"`.
- `scripts/package-macos.py`:
  - Убрать `tunnel-client.lock.json`, `arch`, `lock`, `vendor`, `runtime`, копирование и подпись `tunnel-client`.
  - Собирать `Gemini Local MCP.app` (`CFBundleIdentifier = "app.localfiles.gemini.desktop"`) и `Install Gemini Local MCP.app` (`CFBundleIdentifier = "app.localfiles.gemini.installer"`).
  - В `Info.plist` добавить `NSDocumentsFolderUsageDescription`, `NSDesktopFolderUsageDescription` и `NSDownloadsFolderUsageDescription`.
  - Включить копию корневого MIT `LICENSE` в `Resources/LICENSE.txt` (помимо `Third Party Notices.txt`).
  - Усилить проверку приватных данных до паритета с `package-windows.py`: проверять `USER_FILES = {'folders.json', 'connection.json', 'tunnel.json', 'health.url', 'welcome.seen', 'folders.tray.lock'}`, префикс `.env`, а также `str(project)` и `str(pathlib.Path.home())`.
- `scripts/build-installer-windows.ps1`: убрать `fetch-tunnel-runtime.py`, имя архива `dist/Gemini-Local-MCP-$version-windows-x64.zip`.
- `scripts/package-windows.py`:
  - `PRODUCT = 'app.localfiles.gemini.desktop'`, убрать `tunnel-client.lock.json` и `tunnel-client.exe`.
  - Добавить `'folders.tray.lock'` в `USER_FILES`.
  - Включить копию корневого MIT `LICENSE` в `payload/licenses/LICENSE.txt`.
  - Имя архива `Gemini-Local-MCP-{version}-windows-x64.zip`, сохранить `install-manifest.json` (SHA-256) и `check_private_data`.
- `scripts/verify-distribution.py` (macOS):
  - Обновить под `Install Gemini Local MCP.app`, `Gemini Local MCP.app`, `app.localfiles.gemini.desktop`, `Gemini Local MCP <version>`, `Gemini Local MCP backup *`, `Resources/LICENSE.txt` и новый формат `connection.json` (`public_url`, `port`, `credential_id`).
  - Убрать тест миграции `Local Files.app`; вместо него проверить, что соседний `Strigov Local MCP.app` не затрагивается, а попытка `--install-to` поверх чужого `.app` или непустого каталога завершается отказом без изменения файлов.
  - Заменить удалённый `packaged_runtime_accepts_generated_profile_without_external_account` на живой локальный probe установленного `Gemini Local MCP.app/Contents/MacOS/local-files` в режиме `serve-http --secrets-stdin` (проверка `/healthz` → `200 {"ok":true,"service":"gemini-local-mcp"}` и `POST /mcp` без токена → `401`) + stdio MCP probe (`initialize`, `tools/list`, `list_roots`); если доступны `node_modules` и Node ≥ 22, дополнительно прогонять `node --test test/native.test.mjs`.
- `scripts/verify-windows-distribution.py`:
  - Обновить под `Gemini Local MCP`, убрать `tunnel-client.exe`, добавить проверку `payload/licenses/LICENSE.txt`, обновить `connection.json` фикстуру на `public_url`/`port`/`credential_id`, в тесте повреждения payload портить `local-files.exe`, заменить удалённый `packaged_runtime_...` на живой probe `serve-http --secrets-stdin` против установленного `local-files.exe`.
- `test/test_windows_packaging.py`: обновить под `app.localfiles.gemini.desktop` и без `tunnel-client.exe`, добавить проверку `folders.tray.lock` в `test_user_settings_and_personal_paths_are_rejected`.
- `.github/workflows/native.yml`: добавить `cargo clippy --locked --no-default-features --all-targets -- -D warnings`, `cargo test --locked --no-default-features` и запуск `unittest` для `test/test_windows_packaging.py` через `python` на Windows / `python3` на macOS (`if [[ "$RUNNER_OS" == "Windows" ]]`).

### 4. Документация
- `README.md` (основной, русский) и `README.en.md` (английский):
  - Явная атрибуция MIT-форка [strigov/strigov-local-mcp](https://github.com/strigov/strigov-local-mcp), без битых ссылок на релизы оригинала и без выдуманного URL форка (ссылаемся на раздел Releases форка и сборку из исходников).
  - Честная таблица форматов: работают текстовые/OCR PDF, DOCX/DOCM (с правками и комментариями), XLSX/XLSM/XLS, EML/MSG + вложения, ZIP, UTF-8 / Windows-1251 текст; **явно указано**, что веб-чат `gemini.google.com` сейчас отбрасывает MCP-блоки изображений/сканов без текстового слоя (их нужно прикреплять вручную или прогонять локальным OCR).
  - Пошаговая установка (macOS DMG / Windows ZIP + Gatekeeper/SmartScreen для неподписанной сборки).
  - Пошаговая настройка туннеля: **Tailscale Funnel** (точные команды для macOS и Windows с `--bg 8787`) и **Cloudflare Tunnel** (для владельцев своего домена).
  - Подключение в `gemini.google.com` через **Customize → Connectors → + Custom**, вставка `MCP URL` и кода доступа; явная пометка, что папки можно добавлять и отключать в любой момент без перезапуска.
  - Безопасность (read-only `cap-std`, Seatbelt на `localhost:<port>`, OAuth 2.1 + PKCE, Keychain/Credential Manager, ротация сессий, работа после перезагрузки) и сборка из исходников.
- `docs/distribution-readme.txt` и `docs/distribution-readme-windows.txt`: краткие памятки внутри дистрибутива (с актуальными путями `~/Applications/Gemini Local MCP.app`, `~/Library/Application Support/Local Files Gemini`, `%LOCALAPPDATA%\Programs\Gemini Local MCP`, `%LOCALAPPDATA%\Local Files Gemini`, задачей `Local Files Gemini MCP` и путём `Customize → Connectors → + Custom`).
- `docs/technical-reference.md`: обновить разделы архитектуры (Streamable HTTP + OAuth 2.1 + внешний HTTPS-туннель вместо `tunnel-client`), безопасности, сборки и структуры репозитория.

---

## Критерии приёмки и проверки Этапа 3

1. `cargo fmt --check`
2. `cargo clippy --locked --all-targets -- -D warnings`
3. `cargo clippy --locked --no-default-features --all-targets -- -D warnings`
4. Полный `cargo test --locked` (включая `local-files-installer` и `tests/seatbelt_http.rs`) + `cargo test --locked --no-default-features`
5. `python3 -m unittest test/test_windows_packaging.py`
6. Сборка и полная верификация реального macOS-установщика (предварительно очистив `target` для экономии места на диске):
   - `sh scripts/build-installer.sh` → `dist/Gemini-Local-MCP-2.2.1-macos-arm64.dmg` + `.sha256` (с basename)
   - `python3 scripts/verify-distribution.py dist/Gemini-Local-MCP-2.2.1-macos-arm64.dmg` (проверяет `--check`, чистую установку, обновление с бэкапом, сохранение `folders.json`/`connection.json`, отказ на чужую папку, нетронутость соседнего `Strigov Local MCP.app`, `codesign --verify --strict --deep`, `LICENSE.txt`, отсутствие приватных путей, живой `serve-http --secrets-stdin` и stdio MCP).
7. Отсутствие ссылок на `tunnel-client` и `ChatGPT` в установщиках, скриптах упаковки/верификации и пользовательских инструкциях.
