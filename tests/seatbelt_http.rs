#![cfg(target_os = "macos")]

use std::{
    io::{Read, Write},
    net::{TcpListener, TcpStream},
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};

struct Guard(Child);
impl Drop for Guard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn seatbelt_policy(port: u16) -> String {
    format!(
        "(version 1) (allow default) (deny file-write*) (deny process-fork) (deny network*) \
(allow network-bind (local ip \"localhost:{port}\")) \
(allow network-inbound (local ip \"localhost:{port}\"))"
    )
}

#[test]
fn seatbelt_allows_serve_http_on_localhost_and_blocks_file_writes() {
    let temp = tempfile::tempdir().unwrap();
    let folders = temp.path().join("folders.json");
    std::fs::write(&folders, r#"{"version":1,"roots":[],"next_root_id":1}"#).unwrap();

    // Reserve a free ephemeral loopback port.
    let port = {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().port()
    };
    let policy = seatbelt_policy(port);

    // 1. Verify file writes are denied without requiring process-fork.
    let probe_file = temp.path().join("must-not-exist");
    let write_attempt = Command::new("/usr/bin/sandbox-exec")
        .args(["-p", &policy, "/bin/sh", "-c", ": > \"$1\"", "_"])
        .arg(&probe_file)
        .output()
        .unwrap();
    assert!(!write_attempt.status.success());
    assert!(!probe_file.exists());

    // 2. Launch real `local-files serve-http --secrets-stdin` inside Seatbelt.
    let exe = env!("CARGO_BIN_EXE_local-files");
    let mut child = Guard(
        Command::new("/usr/bin/sandbox-exec")
            .args(["-p", &policy, exe, "serve-http", "--config"])
            .arg(&folders)
            .args([
                "--public-url",
                "https://seatbelt-test.ts.net",
                "--port",
                &port.to_string(),
                "--secrets-stdin",
            ])
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let secrets = format!(
        r#"{{"version":1,"registration_secret":"{}","token_secret":"{}","passcode":"ABCD-2345"}}"#,
        "11".repeat(32),
        "22".repeat(32)
    );
    {
        let mut stdin = child.0.stdin.take().unwrap();
        stdin.write_all(secrets.as_bytes()).unwrap();
    }

    // 3. Poll /healthz until ready.
    let deadline = Instant::now() + Duration::from_secs(5);
    let health_body = loop {
        assert!(
            child.0.try_wait().unwrap().is_none(),
            "Sandboxed serve-http exited unexpectedly"
        );
        if let Ok(mut stream) = TcpStream::connect_timeout(
            &format!("127.0.0.1:{port}").parse().unwrap(),
            Duration::from_millis(200),
        ) {
            let _ = stream.set_read_timeout(Some(Duration::from_secs(1)));
            write!(
                stream,
                "GET /healthz HTTP/1.0\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n"
            )
            .unwrap();
            let mut resp = String::new();
            stream.read_to_string(&mut resp).unwrap();
            if resp.starts_with("HTTP/1.1 200") || resp.starts_with("HTTP/1.0 200") {
                break resp.split_once("\r\n\r\n").unwrap().1.to_owned();
            }
        }
        assert!(Instant::now() < deadline, "Timed out waiting for /healthz");
        std::thread::sleep(Duration::from_millis(50));
    };
    let parsed: serde_json::Value = serde_json::from_str(&health_body).unwrap();
    assert_eq!(parsed["ok"], true);
    assert_eq!(parsed["service"], "gemini-local-mcp");

    // 4. Unauthenticated POST /mcp must return 401.
    let mut stream = TcpStream::connect(format!("127.0.0.1:{port}")).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(1)))
        .unwrap();
    write!(
        stream,
        "POST /mcp HTTP/1.1\r\nHost: seatbelt-test.ts.net\r\nConnection: close\r\nContent-Length: 2\r\n\r\n{{}}"
    )
    .unwrap();
    let mut resp = String::new();
    stream.read_to_string(&mut resp).unwrap();
    assert!(resp.starts_with("HTTP/1.1 401"), "{resp}");
}
