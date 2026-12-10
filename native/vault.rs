use crate::oauth;
#[cfg(target_os = "macos")]
use anyhow::Context;
use anyhow::Result;
use serde::{Deserialize, Serialize};

#[cfg(any(target_os = "macos", all(target_os = "windows", feature = "desktop")))]
const SERVICE: &str = "app.localfiles.gemini.oauth";
const MAX_SECRETS_JSON_LEN: usize = 4096;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct StoredSecrets {
    pub version: u32,
    pub registration_secret: String,
    pub token_secret: String,
    pub passcode: String,
}

impl StoredSecrets {
    #[cfg_attr(
        not(all(feature = "desktop", any(target_os = "macos", target_os = "windows"))),
        allow(dead_code)
    )]
    pub fn generate() -> Result<Self> {
        Ok(Self {
            version: 1,
            registration_secret: oauth::generate_hex_32()?,
            token_secret: oauth::generate_hex_32()?,
            passcode: oauth::generate_passcode()?,
        })
    }

    #[cfg_attr(
        not(all(feature = "desktop", any(target_os = "macos", target_os = "windows"))),
        allow(dead_code)
    )]
    pub fn rotate_sessions(&self) -> Result<Self> {
        self.validate()?;
        Ok(Self {
            version: 1,
            registration_secret: self.registration_secret.clone(),
            token_secret: oauth::generate_hex_32()?,
            passcode: oauth::generate_passcode()?,
        })
    }

    pub fn validate(&self) -> Result<([u8; 32], [u8; 32])> {
        anyhow::ensure!(self.version == 1, "Unsupported secrets version");
        let reg = oauth::decode_hex_32(&self.registration_secret)?;
        let tok = oauth::decode_hex_32(&self.token_secret)?;
        oauth::validate_passcode(&self.passcode)?;
        Ok((reg, tok))
    }

    pub fn to_compact_json(&self) -> Result<String> {
        self.validate()?;
        let encoded = serde_json::to_string(self)?;
        anyhow::ensure!(
            encoded.len() <= MAX_SECRETS_JSON_LEN,
            "Secrets payload too large"
        );
        Ok(encoded)
    }

    pub fn from_json(bytes: &[u8]) -> Result<Self> {
        anyhow::ensure!(
            bytes.len() <= MAX_SECRETS_JSON_LEN,
            "Invalid stored secrets payload"
        );
        let parsed: Self = serde_json::from_slice(bytes)
            .map_err(|_| anyhow::anyhow!("Invalid stored secrets payload"))?;
        parsed
            .validate()
            .map_err(|_| anyhow::anyhow!("Invalid stored secrets payload"))?;
        Ok(parsed)
    }

    #[cfg_attr(
        not(all(feature = "desktop", any(target_os = "macos", target_os = "windows"))),
        allow(dead_code)
    )]
    pub fn save(&self, account: &str) -> Result<()> {
        let compact = self.to_compact_json()?;
        set(account, &compact)
    }

    #[cfg_attr(not(any(target_os = "macos", target_os = "windows")), allow(dead_code))]
    pub fn load(account: &str) -> Result<Self> {
        let raw = get(account)?;
        Self::from_json(&raw)
    }
}

pub fn validate(secret: &str) -> Result<()> {
    anyhow::ensure!(
        !secret.trim().is_empty()
            && secret.len() <= 16_384
            && !secret.chars().any(char::is_control),
        "Некорректный формат секрета для системного хранилища"
    );
    Ok(())
}

#[cfg(target_os = "macos")]
pub fn set(account: &str, secret: &str) -> Result<()> {
    validate(secret)?;
    security_framework::passwords::set_generic_password(SERVICE, account, secret.as_bytes())
        .context("Не удалось сохранить секрет в macOS Keychain")
}
#[cfg(target_os = "macos")]
pub fn get(account: &str) -> Result<Vec<u8>> {
    Ok(security_framework::passwords::generic_password(
        security_framework::passwords::PasswordOptions::new_generic_password(SERVICE, account),
    )
    .context("Секрет подключения не найден в macOS Keychain. Настройте подключение заново.")?
    .to_vec())
}
#[cfg(target_os = "macos")]
pub fn delete(account: &str) -> Result<()> {
    security_framework::passwords::delete_generic_password(SERVICE, account)
        .context("Не удалось удалить секрет из macOS Keychain")
}

#[cfg(all(target_os = "windows", feature = "desktop"))]
mod windows {
    use super::*;
    use windows_sys::Win32::{Foundation::GetLastError, Security::Credentials::*};
    fn target(account: &str) -> Vec<u16> {
        format!("{SERVICE}/{account}")
            .encode_utf16()
            .chain(Some(0))
            .collect()
    }
    pub fn set(account: &str, secret: &str) -> Result<()> {
        validate(secret)?;
        let mut name = target(account);
        let mut bytes = secret.as_bytes().to_vec();
        let credential = CREDENTIALW {
            Type: CRED_TYPE_GENERIC,
            TargetName: name.as_mut_ptr(),
            CredentialBlobSize: bytes.len() as u32,
            CredentialBlob: bytes.as_mut_ptr(),
            Persist: CRED_PERSIST_LOCAL_MACHINE,
            ..unsafe { std::mem::zeroed() }
        };
        let ok = unsafe { CredWriteW(&credential, 0) };
        anyhow::ensure!(
            ok != 0,
            "Credential Manager could not save the secret ({})",
            unsafe { GetLastError() }
        );
        Ok(())
    }
    pub fn get(account: &str) -> Result<Vec<u8>> {
        let mut credential = std::ptr::null_mut();
        let ok = unsafe {
            CredReadW(
                target(account).as_ptr(),
                CRED_TYPE_GENERIC,
                0,
                &mut credential,
            )
        };
        anyhow::ensure!(
            ok != 0,
            "Секрет подключения не найден в Windows Credential Manager"
        );
        let value = unsafe {
            std::slice::from_raw_parts(
                (*credential).CredentialBlob,
                (*credential).CredentialBlobSize as usize,
            )
            .to_vec()
        };
        unsafe { CredFree(credential.cast()) };
        Ok(value)
    }
    pub fn delete(account: &str) -> Result<()> {
        anyhow::ensure!(
            unsafe { CredDeleteW(target(account).as_ptr(), CRED_TYPE_GENERIC, 0) } != 0,
            "Не удалось удалить секрет из Windows Credential Manager"
        );
        Ok(())
    }
}
#[cfg(all(target_os = "windows", feature = "desktop"))]
pub use windows::{delete, get, set};

#[cfg(not(any(target_os = "macos", all(target_os = "windows", feature = "desktop"))))]
#[allow(dead_code)]
pub fn set(_account: &str, secret: &str) -> Result<()> {
    validate(secret)?;
    anyhow::bail!("System credential storage requires macOS or the Windows desktop build")
}
#[cfg(not(any(target_os = "macos", all(target_os = "windows", feature = "desktop"))))]
#[allow(dead_code)]
pub fn get(_account: &str) -> Result<Vec<u8>> {
    anyhow::bail!("System credential storage requires macOS or the Windows desktop build")
}
#[cfg(not(any(target_os = "macos", all(target_os = "windows", feature = "desktop"))))]
#[allow(dead_code)]
pub fn delete(_account: &str) -> Result<()> {
    anyhow::bail!("System credential storage requires macOS or the Windows desktop build")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stored_secrets_generate_rotate_and_compact_json() -> Result<()> {
        let s1 = StoredSecrets::generate()?;
        s1.validate()?;
        let compact = s1.to_compact_json()?;
        assert!(!compact.contains('\n'));
        validate(&compact)?;
        assert_eq!(StoredSecrets::from_json(compact.as_bytes())?, s1);

        let s2 = s1.rotate_sessions()?;
        s2.validate()?;
        assert_eq!(s2.registration_secret, s1.registration_secret);
        assert_ne!(s2.token_secret, s1.token_secret);

        let mut bad = s1.clone();
        bad.version = 2;
        assert!(bad.validate().is_err());
        let mut bad_hex = s1;
        bad_hex.token_secret = "not-hex".into();
        assert!(bad_hex.validate().is_err());
        assert!(StoredSecrets::from_json(&vec![b' '; MAX_SECRETS_JSON_LEN + 1]).is_err());
        Ok(())
    }

    #[cfg(all(target_os = "windows", feature = "desktop"))]
    #[test]
    fn credential_manager_roundtrip_uses_only_a_synthetic_record() -> anyhow::Result<()> {
        let account = format!(
            "test-{:x}-{:x}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)?
                .as_nanos()
        );
        struct Cleanup<'a>(&'a str);
        impl Drop for Cleanup<'_> {
            fn drop(&mut self) {
                let _ = super::delete(self.0);
            }
        }
        let _cleanup = Cleanup(&account);
        assert!(super::get(&account).is_err());
        super::set(&account, "synthetic-placeholder")?;
        assert!(super::get(&account)? == b"synthetic-placeholder");
        super::delete(&account)?;
        assert!(super::get(&account).is_err());
        Ok(())
    }
}
