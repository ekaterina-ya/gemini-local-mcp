<div align="center">

[Русский](README.md) · **English**

# Gemini Local MCP

### Your local folders — directly inside Gemini web chat.

Search and read contracts, spreadsheets, emails, archives, and documents in `gemini.google.com` without attaching files manually to every conversation.<br>
You choose the folders. Access is strictly **read-only**.

macOS Apple Silicon · Windows x64 · [MIT](LICENSE) · Fork of [strigov/strigov-local-mcp](https://github.com/strigov/strigov-local-mcp)

</div>

## Overview

**Gemini Local MCP** is a native Rust desktop tray app and read-only **MCP Streamable HTTP** server with built-in stateless **OAuth 2.1 (PKCE)** authentication. It requires no Node.js, Python, or Docker on the user's machine.

It is an MIT fork of [strigov/strigov-local-mcp](https://github.com/strigov/strigov-local-mcp) adapted for **Google Gemini web chat** (`gemini.google.com`). Instead of OpenAI's `tunnel-client`, it speaks standard MCP Streamable HTTP on `127.0.0.1:<port>` and works with your own HTTPS tunnel (such as **Tailscale Funnel** or **Cloudflare Tunnel**). Its app bundle ID, data directory (`Local Files Gemini`), autostart service, and Keychain / Credential Manager entries are completely isolated from the upstream ChatGPT app.

## Supported Formats

| Format | What Gemini receives |
|---|---|
| **PDF (text / OCR layer)** | Extracted text with page numbers and cursor pagination. |
| **Word: DOCX, DOCM** | Paragraphs, tables, tracked changes (`{++…++}`, `{--…--}`), and comments with authors/dates. |
| **Excel: XLSX, XLSM, XLS** | Cached cell values by sheet and row (formulas are not recalculated). |
| **Email: EML, MSG** | Headers, body text, and attachments via `::N`. |
| **ZIP** | Directory listing and in-memory reading of nested documents (up to 3 `::` levels). |
| **Text, Markdown, CSV, source code** | UTF-8 or Windows-1251 text with line numbers. |
| **Images & scan-only PDFs (no text layer)** | **Gemini web chat limitation:** the server can locate these files and report metadata (size, dimensions), but `gemini.google.com` currently strips MCP `image` and binary PDF `resource` blocks before passing tool results to the model. Attach images and un-OCR'd scans directly to chat (or run local OCR first). |

## Quick Setup

### 1. Install the app
Download the installer from this repository's **Releases** page (or build from source below):
- **macOS (Apple Silicon, macOS 13+):** open `Gemini-Local-MCP-<version>-macos-arm64.dmg` → run **Install Gemini Local MCP.app**. The app installs to `~/Applications/Gemini Local MCP.app` and runs as a **server-rack icon in the top menu bar**.
- **Windows 10/11 x64:** extract the entire `Gemini-Local-MCP-<version>-windows-x64.zip` archive and run `local-files-installer.exe` (no administrator rights required).

*(Release builds are not notarized / Authenticode-signed; approve Gatekeeper / SmartScreen or clear quarantine via `xattr -dr com.apple.quarantine` on macOS.)*

### 2. Expose `127.0.0.1:8787` via your HTTPS tunnel
- **Tailscale Funnel (easiest, free, no domain needed):**
  - macOS: `/Applications/Tailscale.app/Contents/MacOS/tailscale funnel --bg 8787`
  - Windows: `tailscale funnel --bg 8787`
  - Copy the printed `https://<device>.<tailnet>.ts.net/` URL.
- **Cloudflare Tunnel (if you own a domain):** point your tunnel hostname to `http://127.0.0.1:8787`.

### 3. Connect in Gemini
1. Click the tray icon → **Подключение Gemini → Настроить URL и порт…**, paste your HTTPS URL, and confirm port `8787`.
2. Copy the displayed **MCP URL** (`https://.../mcp`) and **Access Code**.
3. Open **[gemini.google.com](https://gemini.google.com)** → **Customize → Connectors → + Custom**, paste the MCP URL, and enter the Access Code in the OAuth prompt.
4. Click the tray icon → **Подключённые папки → Добавить папки…** (multi-select supported; folders become available immediately without restart).

## Security

- **Read-only via `cap-std`:** no write/delete/exec tools; blocks `..`, absolute paths, symlinks, `.env*`, `.git`, `.ssh`, `.aws`, `node_modules`, and private keys.
- **macOS Seatbelt:** background HTTP server runs inside `/usr/bin/sandbox-exec` denying file writes, `process-fork`, and all outbound network traffic (loopback `localhost:<port>` bind/inbound only).
- **Stateless OAuth 2.1 (PKCE):** secrets live only in macOS Keychain / Windows Credential Manager; revoking sessions rotates the token signing key while keeping Gemini's DCR `client_id` valid for one-click reconnect.

## Building from Source

Requires Rust ≥ 1.92 and Python 3:

```sh
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo clippy --locked --no-default-features --all-targets -- -D warnings
cargo test --locked
cargo test --locked --no-default-features
python3 -m unittest test/test_windows_packaging.py

# macOS DMG
sh scripts/build-installer.sh
python3 scripts/verify-distribution.py dist/Gemini-Local-MCP-2.2.1-macos-arm64.dmg
```

See [docs/technical-reference.md](docs/technical-reference.md) for protocol details and limits.

## License

[MIT](LICENSE). Forked from [strigov/strigov-local-mcp](https://github.com/strigov/strigov-local-mcp) (`Copyright (c) 2026 strigov`).
