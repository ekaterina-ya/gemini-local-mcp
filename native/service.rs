#[cfg(any(target_os = "macos", target_os = "windows"))]
use crate::vault::StoredSecrets;
use crate::{
    connection::{self, Connection},
    vault,
};
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
#[cfg(target_os = "macos")]
use std::path::PathBuf;
use std::{
    fs,
    io::{Read, Write},
    net::{Ipv4Addr, SocketAddr, TcpStream},
    path::Path,
    process::Command,
    time::Duration,
};

#[cfg(target_os = "macos")]
pub const LABEL: &str = "app.localfiles.gemini.server";
#[cfg(target_os = "windows")]
const TASK_NAME: &str = "Local Files Gemini MCP";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Health {
    pub live: bool,
    pub ready: bool,
    pub connected: bool,
    pub message: String,
}

// Loopback-only, bounded HTTP. No TLS stack, shell, or child process for periodic checks.
fn probe_healthz(port: u16) -> Result<bool> {
    let address = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
    let mut stream = TcpStream::connect_timeout(&address, Duration::from_millis(600))?;
    stream.set_read_timeout(Some(Duration::from_millis(600)))?;
    stream.set_write_timeout(Some(Duration::from_millis(600)))?;
    write!(
        stream,
        "GET /healthz HTTP/1.0\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n"
    )?;
    let mut output = String::new();
    stream.take(64 * 1024).read_to_string(&mut output)?;
    let ok_status = output
        .lines()
        .next()
        .is_some_and(|line| line.split_whitespace().nth(1) == Some("200"));
    if !ok_status {
        return Ok(false);
    }
    let body = output
        .split_once("\r\n\r\n")
        .map(|(_, body)| body)
        .unwrap_or("");
    let parsed: serde_json::Value = serde_json::from_str(body)?;
    Ok(parsed["ok"] == true && parsed["service"] == "gemini-local-mcp")
}

pub fn health(folders: &Path) -> Health {
    let conn = match Connection::load(folders) {
        Ok(Some(c)) => c,
        Ok(None) => {
            return Health {
                live: false,
                ready: false,
                connected: false,
                message: "Подключение к Gemini не настроено".into(),
            };
        }
        Err(_) => {
            return Health {
                live: false,
                ready: false,
                connected: false,
                message: "Не удалось прочитать настройки подключения".into(),
            };
        }
    };
    if probe_healthz(conn.port).unwrap_or(false) {
        Health {
            live: true,
            ready: true,
            connected: true,
            message: format!("Сервер запущен (127.0.0.1:{})", conn.port),
        }
    } else {
        Health {
            live: false,
            ready: false,
            connected: false,
            message: "Сервер остановлен".into(),
        }
    }
}

#[cfg(target_os = "macos")]
pub(crate) fn seatbelt_policy(port: u16) -> String {
    format!(
        "(version 1) (allow default) (deny file-write*) (deny process-fork) (deny network*) \
(allow network-bind (local ip \"localhost:{port}\")) \
(allow network-inbound (local ip \"localhost:{port}\"))"
    )
}

#[cfg(target_os = "macos")]
fn domain() -> String {
    format!("gui/{}", unsafe { libc::getuid() })
}

#[cfg(target_os = "macos")]
fn launch_agent_plist(label: &str) -> Result<PathBuf> {
    Ok(
        PathBuf::from(std::env::var_os("HOME").context("HOME unavailable")?)
            .join("Library/LaunchAgents")
            .join(format!("{label}.plist")),
    )
}

#[cfg(target_os = "macos")]
pub fn register(label: &str, args: Vec<String>, folders: &Path, keep_alive: bool) -> Result<()> {
    let logs = connection::path(folders, "logs")?;
    fs::create_dir_all(&logs)?;
    let mut values = plist::Dictionary::new();
    values.insert("Label".into(), label.into());
    values.insert(
        "ProgramArguments".into(),
        plist::Value::Array(args.into_iter().map(Into::into).collect()),
    );
    values.insert("RunAtLoad".into(), true.into());
    values.insert("KeepAlive".into(), keep_alive.into());
    values.insert("ThrottleInterval".into(), 15i64.into());
    values.insert("LimitLoadToSessionType".into(), "Aqua".into());
    values.insert(
        "ProcessType".into(),
        if keep_alive {
            "Background"
        } else {
            "Interactive"
        }
        .into(),
    );
    values.insert(
        "StandardOutPath".into(),
        logs.join(format!("{label}.stdout.log"))
            .to_string_lossy()
            .into_owned()
            .into(),
    );
    values.insert(
        "StandardErrorPath".into(),
        logs.join(format!("{label}.stderr.log"))
            .to_string_lossy()
            .into_owned()
            .into(),
    );
    let target = launch_agent_plist(label)?;
    let mut bytes = Vec::new();
    plist::Value::Dictionary(values).to_writer_xml(&mut bytes)?;
    connection::atomic_write(&target, &bytes)?;
    Ok(())
}

#[cfg(target_os = "macos")]
#[cfg_attr(not(feature = "desktop"), allow(dead_code))]
pub fn control(action: &str, folders: &Path) -> Result<()> {
    let domain = domain();
    let target = format!("{domain}/{LABEL}");
    let loaded = Command::new("/bin/launchctl")
        .args(["print", &target])
        .output()?
        .status
        .success();
    if action == "stop" {
        if loaded {
            checked(
                Command::new("/bin/launchctl").args(["bootout", &target]),
                "Остановить сервер",
            )?;
        }
        return Ok(());
    }
    anyhow::ensure!(
        matches!(action, "start" | "restart"),
        "Unknown service action"
    );
    anyhow::ensure!(
        Connection::load(folders)?.is_some(),
        "Сначала настройте подключение к Gemini"
    );
    let exe = std::env::current_exe()?;
    register(
        LABEL,
        vec![
            exe.to_string_lossy().into_owned(),
            "background".into(),
            "--config".into(),
            folders.to_string_lossy().into_owned(),
        ],
        folders,
        true,
    )?;
    if !loaded {
        let plist = launch_agent_plist(LABEL)?;
        checked(
            Command::new("/bin/launchctl")
                .arg("bootstrap")
                .arg(&domain)
                .arg(plist),
            "Запустить сервер",
        )?;
    } else {
        let mut command = Command::new("/bin/launchctl");
        command.arg("kickstart");
        if action == "restart" {
            command.arg("-k");
        }
        checked(command.arg(target), "Запустить сервер")?;
    }
    Ok(())
}

#[cfg(target_os = "windows")]
#[cfg_attr(not(feature = "desktop"), allow(dead_code))]
pub fn control(action: &str, folders: &Path) -> Result<()> {
    if action == "stop" || action == "restart" {
        let _ = Command::new("schtasks")
            .args(["/End", "/TN", TASK_NAME])
            .output();
        if action == "stop" {
            return Ok(());
        }
    }
    anyhow::ensure!(
        Connection::load(folders)?.is_some(),
        "Сначала настройте подключение к Gemini"
    );
    // `/SC ONLOGON` means "any user" and needs administrator rights; a logon
    // trigger bound to the current user can be registered from XML without them.
    let dir = tempfile::tempdir()?;
    let xml = dir.path().join("task.xml");
    fs::write(
        &xml,
        logon_task_xml(&std::env::current_exe()?, folders)
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect::<Vec<_>>(),
    )?;
    checked(
        Command::new("schtasks")
            .args(["/Create", "/F", "/TN", TASK_NAME, "/XML"])
            .arg(&xml),
        "Настроить автозапуск сервера",
    )?;
    checked(
        Command::new("schtasks").args(["/Run", "/TN", TASK_NAME]),
        "Запустить сервер",
    )
}

#[cfg(target_os = "windows")]
fn logon_task_xml(exe: &Path, folders: &Path) -> String {
    fn escape(value: &str) -> String {
        value
            .replace('&', "&amp;")
            .replace('<', "&lt;")
            .replace('>', "&gt;")
            .replace('"', "&quot;")
    }
    let user = escape(
        &match (std::env::var("USERDOMAIN"), std::env::var("USERNAME")) {
            (Ok(domain), Ok(name)) => format!("{domain}\\{name}"),
            (_, name) => name.unwrap_or_default(),
        },
    );
    format!(
        "\u{feff}<?xml version=\"1.0\" encoding=\"UTF-16\"?>
<Task version=\"1.2\" xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\">
  <Triggers><LogonTrigger><Enabled>true</Enabled><UserId>{user}</UserId></LogonTrigger></Triggers>
  <Principals><Principal id=\"Author\"><UserId>{user}</UserId><LogonType>InteractiveToken</LogonType><RunLevel>LeastPrivilege</RunLevel></Principal></Principals>
  <Settings><MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy><DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries><StopIfGoingOnBatteries>false</StopIfGoingOnBatteries><ExecutionTimeLimit>PT0S</ExecutionTimeLimit><Enabled>true</Enabled></Settings>
  <Actions Context=\"Author\"><Exec><Command>{}</Command><Arguments>background --config {}</Arguments></Exec></Actions>
</Task>
",
        escape(&connection::command_word(exe)),
        escape(&connection::command_word(folders))
    )
}

#[cfg(not(any(target_os = "macos", target_os = "windows")))]
#[allow(dead_code)]
pub fn control(_action: &str, _folders: &Path) -> Result<()> {
    anyhow::bail!("Service controls require macOS or Windows")
}

#[cfg(any(target_os = "macos", target_os = "windows"))]
fn checked(command: &mut Command, action: &str) -> Result<()> {
    let output = command.output()?;
    let message = if output.stderr.trim_ascii().is_empty() {
        &output.stdout
    } else {
        &output.stderr
    };
    anyhow::ensure!(
        output.status.success(),
        "{action}: {}",
        console_text(message).trim()
    );
    Ok(())
}

/// Windows console tools (schtasks, taskkill) write in the OEM code page, e.g. CP866.
#[cfg(all(target_os = "windows", feature = "desktop"))]
fn console_text(bytes: &[u8]) -> String {
    use windows_sys::Win32::Globalization::{CP_OEMCP, MultiByteToWideChar};
    let Ok(size) = i32::try_from(bytes.len()) else {
        return String::from_utf8_lossy(bytes).into_owned();
    };
    if size == 0 {
        return String::new();
    }
    // SAFETY: the input slice is valid for `size` bytes; a null output asks for the length.
    let len =
        unsafe { MultiByteToWideChar(CP_OEMCP, 0, bytes.as_ptr(), size, std::ptr::null_mut(), 0) };
    if len <= 0 {
        return String::from_utf8_lossy(bytes).into_owned();
    }
    let mut wide = vec![0u16; len as usize];
    // SAFETY: `wide` holds exactly the `len` UTF-16 units reported above.
    let written =
        unsafe { MultiByteToWideChar(CP_OEMCP, 0, bytes.as_ptr(), size, wide.as_mut_ptr(), len) };
    String::from_utf16_lossy(&wide[..written.max(0) as usize])
}
#[cfg(all(
    any(target_os = "macos", target_os = "windows"),
    not(all(target_os = "windows", feature = "desktop"))
))]
fn console_text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

#[cfg(target_os = "macos")]
fn make_cloexec_pipe() -> Result<(std::os::fd::OwnedFd, std::os::fd::OwnedFd)> {
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    let mut fds = [0i32; 2];
    anyhow::ensure!(
        unsafe { libc::pipe(fds.as_mut_ptr()) } == 0,
        "pipe() failed: {}",
        std::io::Error::last_os_error()
    );
    // Immediately take ownership of both descriptors so neither leaks on error.
    let read_fd = unsafe { OwnedFd::from_raw_fd(fds[0]) };
    let write_fd = unsafe { OwnedFd::from_raw_fd(fds[1]) };
    for fd in [read_fd.as_raw_fd(), write_fd.as_raw_fd()] {
        anyhow::ensure!(
            unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) } == 0,
            "fcntl(FD_CLOEXEC) failed: {}",
            std::io::Error::last_os_error()
        );
    }
    Ok((read_fd, write_fd))
}

#[cfg(target_os = "macos")]
pub fn background(folders: &Path) -> Result<()> {
    use std::os::unix::process::CommandExt;
    use std::process::Stdio;
    let conn = Connection::load(folders)?.context("Подключение не настроено")?;
    let secrets = StoredSecrets::load(&conn.credential_id)?;
    let payload = secrets.to_compact_json()?;
    anyhow::ensure!(
        payload.len() <= 4096,
        "Secrets payload exceeds atomic pipe write size"
    );
    let (read_fd, write_fd) = make_cloexec_pipe()?;
    {
        let mut writer = fs::File::from(write_fd);
        writer.write_all(payload.as_bytes())?;
    }
    let exe = std::env::current_exe()?;
    let policy = seatbelt_policy(conn.port);
    let mut command = Command::new("/usr/bin/sandbox-exec");
    command
        .args(["-p", &policy])
        .arg(&exe)
        .args(["serve-http", "--config"])
        .arg(folders)
        .args(["--public-url", &conn.public_url, "--port"])
        .arg(conn.port.to_string())
        .arg("--secrets-stdin")
        .env_clear()
        .env("PATH", "/usr/bin:/bin:/usr/sbin:/sbin")
        .stdin(Stdio::from(read_fd));
    for name in ["HOME", "TMPDIR"] {
        if let Some(value) = std::env::var_os(name) {
            command.env(name, value);
        }
    }
    Err(command.exec().into())
}

#[cfg(target_os = "windows")]
pub fn background(folders: &Path) -> Result<()> {
    let run = || -> Result<()> {
        let conn = Connection::load(folders)?.context("Подключение не настроено")?;
        let secrets = StoredSecrets::load(&conn.credential_id)?;
        let oauth = crate::oauth::OAuthState::from_stored_secrets(&conn.public_url, &secrets)?;
        crate::http::serve_with_oauth(folders.to_path_buf(), oauth, conn.port, None)
    };
    if let Err(err) = run() {
        if let Ok(logs) = connection::path(folders, "logs") {
            let _ = fs::create_dir_all(&logs);
            if let Ok(mut file) = fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(logs.join("server.stderr.log"))
            {
                let _ = writeln!(file, "Background server failed: {err}");
            }
        }
        return Err(err);
    }
    Ok(())
}

#[cfg(not(any(target_os = "macos", target_os = "windows")))]
pub fn background(_folders: &Path) -> Result<()> {
    anyhow::bail!("Background service requires macOS or Windows")
}

pub fn worker(folders: &Path) -> Result<()> {
    // Build the child environment explicitly: no secrets reach stdio MCP.
    let exe = std::env::current_exe()?;
    #[cfg(target_os = "macos")]
    let mut command = {
        let policy =
            "(version 1) (allow default) (deny file-write*) (deny network*) (deny process-fork)";
        let mut cmd = Command::new("/usr/bin/sandbox-exec");
        cmd.args(["-p", policy]).arg(&exe);
        cmd
    };
    #[cfg(not(target_os = "macos"))]
    let mut command = Command::new(&exe);
    command
        .arg("serve")
        .arg("--config")
        .arg(folders)
        .env_clear();
    for name in [
        "HOME",
        "USERPROFILE",
        "LOCALAPPDATA",
        "APPDATA",
        "SystemRoot",
        "TEMP",
        "TMP",
        "TMPDIR",
    ] {
        if let Some(value) = std::env::var_os(name) {
            command.env(name, value);
        }
    }
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        Err(command.exec().into())
    }
    #[cfg(not(unix))]
    {
        anyhow::ensure!(command.status()?.success(), "MCP worker stopped");
        Ok(())
    }
}

#[cfg_attr(
    not(all(feature = "desktop", any(target_os = "macos", target_os = "windows"))),
    allow(dead_code)
)]
pub fn disconnect(folders: &Path) -> Result<()> {
    control("stop", folders)?;
    #[cfg(target_os = "macos")]
    if let Ok(plist) = launch_agent_plist(LABEL) {
        let _ = fs::remove_file(plist);
    }
    #[cfg(target_os = "windows")]
    {
        let _ = Command::new("schtasks")
            .args(["/Delete", "/F", "/TN", TASK_NAME])
            .output();
    }
    if let Some(old) = Connection::load(folders)? {
        fs::remove_file(connection::path(folders, "connection.json")?)?;
        let _ = vault::delete(&old.credential_id);
    }
    Ok(())
}

#[cfg_attr(
    not(all(feature = "desktop", any(target_os = "macos", target_os = "windows"))),
    allow(dead_code)
)]
pub(crate) fn validate_https_url(url: &str) -> Result<()> {
    anyhow::ensure!(
        url.starts_with("https://")
            && url.len() > 8
            && !url.chars().any(|c| c.is_control() || c.is_whitespace()),
        "URL должен начинаться с https:// и не содержать пробелов"
    );
    Ok(())
}

#[cfg_attr(
    not(all(feature = "desktop", any(target_os = "macos", target_os = "windows"))),
    allow(dead_code)
)]
pub fn open_url(url: &str) -> Result<()> {
    validate_https_url(url)?;
    open(Path::new(url))
}

#[cfg_attr(
    not(all(feature = "desktop", any(target_os = "macos", target_os = "windows"))),
    allow(dead_code)
)]
pub fn open(path: &Path) -> Result<()> {
    #[cfg(target_os = "macos")]
    let mut command = Command::new("/usr/bin/open");
    #[cfg(target_os = "windows")]
    let mut command = Command::new("explorer.exe");
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    let mut command = Command::new("xdg-open");
    command
        .arg(path)
        .spawn()
        .context("Не удалось открыть путь или ссылку")?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::oauth::OAuthState;

    #[test]
    fn open_url_rejects_non_https_and_flag_injection() {
        assert!(validate_https_url("https://gemini.google.com").is_ok());
        assert!(validate_https_url("https://box.ts.net/healthz").is_ok());
        for bad in [
            "",
            "https://",
            "http://example.com",
            "file:///etc/passwd",
            "-a",
            "https://example.com/a b",
            "https://example.com/\n",
        ] {
            assert!(validate_https_url(bad).is_err(), "{bad}");
        }
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn seatbelt_policy_locks_to_specific_localhost_port() {
        let p = seatbelt_policy(8787);
        assert!(p.contains("(deny file-write*)"));
        assert!(p.contains("(deny process-fork)"));
        assert!(p.contains("(deny network*)"));
        assert!(p.contains("(allow network-bind (local ip \"localhost:8787\"))"));
        assert!(p.contains("(allow network-inbound (local ip \"localhost:8787\"))"));
    }

    #[test]
    fn health_verifies_service_identity_and_detects_stopped_server() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let folders = temp.path().join("folders.json");
        crate::config::initialize(&folders)?;

        // Unconfigured
        let unconfigured = health(&folders);
        assert!(!unconfigured.connected);
        assert!(unconfigured.message.contains("не настроено"));

        // Start our real HTTP router on an ephemeral port
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        let listener = rt.block_on(tokio::net::TcpListener::bind("127.0.0.1:0"))?;
        let port = listener.local_addr()?.port();
        let oauth = OAuthState::new(
            "https://box.tailnet.ts.net",
            [1u8; 32],
            [2u8; 32],
            "ABCD-2345",
        )?;
        let app = crate::http::build_router(folders.clone(), oauth);
        let (tx, rx) = tokio::sync::oneshot::channel::<()>();
        let server_thread = std::thread::spawn(move || {
            let _ = rt.block_on(async move {
                axum::serve(listener, app)
                    .with_graceful_shutdown(async move {
                        let _ = rx.await;
                    })
                    .await
            });
        });

        let conn = Connection::new("https://box.tailnet.ts.net", port)?;
        conn.save(&folders)?;
        let live = health(&folders);
        assert!(live.live && live.ready && live.connected, "{live:?}");

        let _ = tx.send(());
        let _ = server_thread.join();

        let stopped = health(&folders);
        assert!(!stopped.connected);

        // Spoofed server returning {"ok": true} without our service identifier must fail
        let spoof = std::net::TcpListener::bind("127.0.0.1:0")?;
        let spoof_port = spoof.local_addr()?.port();
        let spoof_thread = std::thread::spawn(move || {
            if let Ok((mut stream, _)) = spoof.accept() {
                let mut buf = [0u8; 512];
                let _ = stream.read(&mut buf);
                let _ = write!(
                    stream,
                    "HTTP/1.0 200 OK\r\nContent-Type: application/json\r\n\r\n{{\"ok\":true}}"
                );
            }
        });
        let spoof_conn = Connection::new("https://box.tailnet.ts.net", spoof_port)?;
        spoof_conn.save(&folders)?;
        assert!(!health(&folders).connected);
        let _ = spoof_thread.join();
        Ok(())
    }

    // Registers a throwaway task exactly as `control` does, without administrator rights.
    #[cfg(target_os = "windows")]
    #[test]
    fn logon_task_registers_for_current_user() -> Result<()> {
        let dir = tempfile::Builder::new()
            .prefix("Gemini Local MCP QA's & co ")
            .tempdir()?;
        let xml = dir.path().join("task.xml");
        std::fs::write(
            &xml,
            logon_task_xml(Path::new(r"C:\Windows\System32\cmd.exe"), dir.path())
                .encode_utf16()
                .flat_map(u16::to_le_bytes)
                .collect::<Vec<_>>(),
        )?;
        let task = format!("Local Files Gemini QA {}", std::process::id());
        let created = checked(
            Command::new("schtasks")
                .args(["/Create", "/F", "/TN", &task, "/XML"])
                .arg(&xml),
            "create",
        );
        let _ = Command::new("schtasks")
            .args(["/Delete", "/F", "/TN", &task])
            .output();
        created
    }
}
