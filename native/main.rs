#![cfg_attr(target_os = "windows", windows_subsystem = "windows")]
mod archive;
mod config;
mod connection;
mod cursor;
mod doc_search;
mod documents;
mod docx;
mod email;
mod filesystem;
mod http;
mod imaging;
mod mcp;
mod msg;
mod oauth;
mod pdf;
mod pdf_page;
mod service;
mod sheets;
mod text;
#[cfg(all(feature = "desktop", any(target_os = "macos", target_os = "windows")))]
mod tray;
mod vault;
mod walk;

fn main() -> anyhow::Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let config_path = args
        .windows(2)
        .find(|v| v[0] == "--config")
        .map(|v| std::path::PathBuf::from(&v[1]))
        .unwrap_or_else(config::default_path);
    match args.first().map(String::as_str).unwrap_or("tray") {
        "serve" => mcp::serve(config_path),
        "serve-http" => {
            let (cfg, public_url, port, secrets_stdin) = parse_serve_http_args(&args[1..])?;
            http::serve(
                cfg.unwrap_or_else(config::default_path),
                public_url,
                port,
                secrets_stdin,
            )
        }
        "worker" => service::worker(&config_path),
        "background" => service::background(&config_path),
        "init" => {
            config::initialize(&config_path)?;
            println!("{}", config_path.display());
            Ok(())
        }
        "check" => {
            let c = config::Config::load(&config_path)?;
            c.validate()?;
            println!("{} folders configured", c.roots.len());
            Ok(())
        }
        "status" => {
            println!(
                "{}",
                serde_json::to_string_pretty(&service::health(&config_path))?
            );
            Ok(())
        }
        "tray" => {
            #[cfg(all(feature = "desktop", any(target_os = "macos", target_os = "windows")))]
            {
                tray::run(config_path)
            }
            #[cfg(not(all(feature = "desktop", any(target_os = "macos", target_os = "windows"))))]
            {
                anyhow::bail!(
                    "Desktop UI is available on macOS and Windows; use serve for headless operation"
                )
            }
        }
        "--version" | "version" => {
            println!("Gemini Local MCP {}", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
        _ => {
            println!(
                "Gemini Local MCP: tray | serve | serve-http --public-url HTTPS_URL [--port PORT] [--secrets-stdin] | init | check | status [--config PATH]"
            );
            Ok(())
        }
    }
}

fn parse_serve_http_args(
    args: &[String],
) -> anyhow::Result<(Option<std::path::PathBuf>, String, u16, bool)> {
    let mut config_path = None;
    let mut public_url = None;
    let mut port = http::DEFAULT_PORT;
    let mut secrets_stdin = false;
    let mut i = 0;
    while i < args.len() {
        let flag = args[i].as_str();
        if flag == "--secrets-stdin" {
            secrets_stdin = true;
            i += 1;
            continue;
        }
        if !matches!(flag, "--config" | "--public-url" | "--port") {
            anyhow::bail!("Unknown flag for serve-http: {flag}");
        }
        let value = args
            .get(i + 1)
            .ok_or_else(|| anyhow::anyhow!("Missing value for {flag}"))?;
        match flag {
            "--config" => config_path = Some(std::path::PathBuf::from(value)),
            "--public-url" => public_url = Some(value.clone()),
            "--port" => {
                port = value
                    .parse::<u16>()
                    .map_err(|_| anyhow::anyhow!("Invalid --port value: {value}"))?;
                anyhow::ensure!(port != 0, "--port must be between 1 and 65535");
            }
            _ => unreachable!(),
        }
        i += 2;
    }
    let public_url = public_url.ok_or_else(|| {
        anyhow::anyhow!("serve-http requires --public-url https://<your-tunnel-host>")
    })?;
    Ok((config_path, public_url, port, secrets_stdin))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_serve_http_args_validates_flags() {
        let s = |v: &[&str]| v.iter().map(|x| (*x).to_owned()).collect::<Vec<_>>();
        let (cfg, url, port, stdin) =
            parse_serve_http_args(&s(&["--public-url", "https://box.ts.net"])).unwrap();
        assert!(cfg.is_none());
        assert_eq!(url, "https://box.ts.net");
        assert_eq!(port, http::DEFAULT_PORT);
        assert!(!stdin);

        let (cfg, url, port, stdin) = parse_serve_http_args(&s(&[
            "--secrets-stdin",
            "--config",
            "/tmp/f.json",
            "--public-url",
            "https://box.ts.net",
            "--port",
            "9000",
        ]))
        .unwrap();
        assert_eq!(cfg.unwrap(), std::path::PathBuf::from("/tmp/f.json"));
        assert_eq!(url, "https://box.ts.net");
        assert_eq!(port, 9000);
        assert!(stdin);

        let (_, _, _, stdin) = parse_serve_http_args(&s(&[
            "--public-url",
            "https://box.ts.net",
            "--secrets-stdin",
        ]))
        .unwrap();
        assert!(stdin);

        for bad in [
            s(&[]),
            s(&["--public-url"]),
            s(&["--public-url", "https://box.ts.net", "--port", "0"]),
            s(&["--public-url", "https://box.ts.net", "--port", "abc"]),
            s(&["--public-url", "https://box.ts.net", "--unknown", "1"]),
        ] {
            assert!(parse_serve_http_args(&bad).is_err(), "{bad:?}");
        }
        let help_err = parse_serve_http_args(&s(&["--help"]))
            .unwrap_err()
            .to_string();
        assert!(help_err.contains("Unknown flag"), "{help_err}");
    }
}
