use crate::oauth;
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::{
    fs,
    io::{Read, Write},
    path::{Path, PathBuf},
};

#[cfg_attr(
    not(all(feature = "desktop", any(target_os = "macos", target_os = "windows"))),
    allow(dead_code)
)]
pub const GEMINI_SETTINGS: &str = "https://gemini.google.com";
#[cfg_attr(
    not(all(feature = "desktop", any(target_os = "macos", target_os = "windows"))),
    allow(dead_code)
)]
pub const TUNNEL_GUIDE: &str = "https://tailscale.com/kb/1223/funnel";

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Connection {
    pub version: u32,
    pub public_url: String,
    pub port: u16,
    // Identifies a Keychain / Credential Manager record; never stores the secret itself.
    pub credential_id: String,
}

pub fn directory(folders: &Path) -> Result<&Path> {
    folders
        .parent()
        .context("Settings require a parent directory")
}

pub fn path(folders: &Path, name: &str) -> Result<PathBuf> {
    Ok(directory(folders)?.join(name))
}

impl Connection {
    #[cfg_attr(
        not(all(feature = "desktop", any(target_os = "macos", target_os = "windows"))),
        allow(dead_code)
    )]
    pub fn new(public_url: &str, port: u16) -> Result<Self> {
        let credential_id = format!(
            "gemini-{:x}-{:x}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)?
                .as_nanos()
        );
        Self::with_credential_id(public_url, port, credential_id)
    }

    #[cfg_attr(
        not(all(feature = "desktop", any(target_os = "macos", target_os = "windows"))),
        allow(dead_code)
    )]
    pub fn with_credential_id(public_url: &str, port: u16, credential_id: String) -> Result<Self> {
        let (normalized, _) = oauth::validate_public_url(public_url.trim())?;
        let conn = Self {
            version: 1,
            public_url: normalized,
            port,
            credential_id,
        };
        conn.validate()?;
        Ok(conn)
    }

    #[cfg_attr(
        not(all(feature = "desktop", any(target_os = "macos", target_os = "windows"))),
        allow(dead_code)
    )]
    pub fn mcp_url(&self) -> String {
        format!("{}/mcp", self.public_url)
    }

    #[cfg_attr(
        not(all(feature = "desktop", any(target_os = "macos", target_os = "windows"))),
        allow(dead_code)
    )]
    pub fn health_url(&self) -> String {
        format!("{}/healthz", self.public_url)
    }

    pub fn validate(&self) -> Result<()> {
        anyhow::ensure!(self.version == 1, "Unsupported connection settings");
        anyhow::ensure!(
            !self.public_url.ends_with('/'),
            "Public URL must not end with '/'"
        );
        oauth::validate_public_url(&self.public_url)?;
        anyhow::ensure!(self.port != 0, "Порт должен быть в диапазоне 1–65535");
        anyhow::ensure!(
            (1..=100).contains(&self.credential_id.len())
                && self
                    .credential_id
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || c == b'-'),
            "Invalid credential record"
        );
        Ok(())
    }

    pub fn load(folders: &Path) -> Result<Option<Self>> {
        let file = match fs::File::open(path(folders, "connection.json")?) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e.into()),
        };
        let mut data = Vec::new();
        file.take(16_385).read_to_end(&mut data)?;
        anyhow::ensure!(data.len() <= 16_384, "Connection settings too large");
        let value: Self = serde_json::from_slice(&data)?;
        value.validate()?;
        Ok(Some(value))
    }

    #[cfg_attr(
        not(all(feature = "desktop", any(target_os = "macos", target_os = "windows"))),
        allow(dead_code)
    )]
    pub fn save(&self, folders: &Path) -> Result<()> {
        self.validate()?;
        atomic_write(
            &path(folders, "connection.json")?,
            &serde_json::to_vec_pretty(self)?,
        )
    }
}

#[cfg_attr(
    not(any(target_os = "macos", all(feature = "desktop", target_os = "windows"))),
    allow(dead_code)
)]
pub fn atomic_write(path: &Path, data: &[u8]) -> Result<()> {
    let parent = path.parent().context("Missing parent directory")?;
    fs::create_dir_all(parent)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(parent, fs::Permissions::from_mode(0o700))?;
    }
    let mut file = tempfile::NamedTempFile::new_in(parent)?;
    file.write_all(data)?;
    file.as_file().sync_all()?;
    file.persist(path)?;
    Ok(())
}

/// Quotes one argument for Windows command lines such as the scheduled task action.
#[cfg(windows)]
pub fn command_word(value: &Path) -> String {
    format!("\"{}\"", value.to_string_lossy())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn connection_roundtrip_normalizes_url_and_validates_fields() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let folders = temp.path().join("folders.json");
        assert!(Connection::load(&folders)?.is_none());

        let conn = Connection::new("https://my-mac.tailnet.ts.net/", 8787)?;
        assert_eq!(conn.public_url, "https://my-mac.tailnet.ts.net");
        assert_eq!(conn.mcp_url(), "https://my-mac.tailnet.ts.net/mcp");
        assert_eq!(conn.health_url(), "https://my-mac.tailnet.ts.net/healthz");
        conn.save(&folders)?;
        let loaded = Connection::load(&folders)?.unwrap();
        assert_eq!(loaded, conn);

        let raw = fs::read_to_string(path(&folders, "connection.json")?)?;
        assert!(!raw.contains("passcode"));
        assert!(!raw.contains("token_secret"));

        assert!(Connection::new("https://my-mac.tailnet.ts.net", 0).is_err());
        assert!(Connection::new("http://my-mac.tailnet.ts.net", 8787).is_err());
        assert!(Connection::new("https://my-mac.tailnet.ts.net/mcp", 8787).is_err());

        let mut trailing = loaded;
        trailing.public_url.push('/');
        assert!(trailing.validate().is_err());
        Ok(())
    }
}
