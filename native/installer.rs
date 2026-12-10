#![cfg_attr(target_os = "windows", windows_subsystem = "windows")]
#[cfg(target_os = "windows")]
mod installer_windows;
#[cfg(not(target_os = "windows"))]
use anyhow::{Context, Result};
#[cfg(not(target_os = "windows"))]
use std::{
    fs,
    path::{Path, PathBuf},
    process::Command,
};

#[cfg(not(target_os = "windows"))]
const BUNDLE_ID: &str = "app.localfiles.gemini.desktop";
#[cfg(not(target_os = "windows"))]
const APP_NAME: &str = "Gemini Local MCP.app";
#[cfg(target_os = "macos")]
const TRAY_LABEL: &str = "app.localfiles.gemini.tray";
#[cfg(target_os = "macos")]
const SERVER_LABEL: &str = "app.localfiles.gemini.server";

#[cfg(not(target_os = "windows"))]
fn payload() -> Result<PathBuf> {
    let executable = std::env::current_exe()?;
    Ok(executable
        .parent()
        .context("Missing executable directory")?
        .join("../Resources")
        .join(APP_NAME))
}

#[cfg(not(target_os = "windows"))]
fn verify(app: &Path) -> Result<()> {
    anyhow::ensure!(
        app.join("Contents/MacOS/local-files").is_file(),
        "В установщике отсутствуют обязательные файлы. Скачайте полный дистрибутив."
    );
    let result = Command::new("/usr/bin/codesign")
        .args(["--verify", "--strict", "--deep"])
        .arg(app)
        .output()?;
    anyhow::ensure!(result.status.success(), "Нарушена целостность приложения");
    Ok(())
}

#[cfg(not(target_os = "windows"))]
fn copy_tree(source: &Path, destination: &Path) -> Result<()> {
    fs::create_dir_all(destination)?;
    for entry in fs::read_dir(source)? {
        let entry = entry?;
        let kind = entry.file_type()?;
        anyhow::ensure!(
            !kind.is_symlink(),
            "Unexpected symlink in installer payload"
        );
        if kind.is_dir() {
            copy_tree(&entry.path(), &destination.join(entry.file_name()))?;
        } else if kind.is_file() {
            fs::copy(entry.path(), destination.join(entry.file_name()))?;
        } else {
            anyhow::bail!("Unexpected special file in installer payload");
        }
    }
    Ok(())
}

#[cfg(not(target_os = "windows"))]
#[derive(Debug, PartialEq, Eq)]
enum Existing {
    Missing,
    Empty,
    Ours,
}

#[cfg(not(target_os = "windows"))]
fn ensure_safe_destination(destination: &Path) -> Result<Existing> {
    let metadata = match fs::symlink_metadata(destination) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Existing::Missing),
        Err(e) => return Err(e.into()),
    };
    anyhow::ensure!(
        metadata.is_dir() && !metadata.file_type().is_symlink(),
        "Путь установки занят файлом или ссылкой: {}",
        destination.display()
    );
    if fs::read_dir(destination)?.next().is_none() {
        return Ok(Existing::Empty);
    }
    let ours = plist::Value::from_file(destination.join("Contents/Info.plist"))
        .ok()
        .and_then(|v| {
            v.as_dictionary()?
                .get("CFBundleIdentifier")?
                .as_string()
                .map(str::to_owned)
        })
        .is_some_and(|id| id == BUNDLE_ID);
    anyhow::ensure!(
        ours,
        "Папка установки содержит чужое приложение или файлы и не будет изменена: {}",
        destination.display()
    );
    Ok(Existing::Ours)
}

#[cfg(target_os = "macos")]
fn gui_pids(app: &Path) -> Result<Vec<i32>> {
    let executable = app.join("Contents/MacOS/local-files");
    let uid = unsafe { libc::getuid() }.to_string();
    let output = Command::new("/bin/ps")
        .args(["-ww", "-axo", "uid=,pid=,comm="])
        .output()?;
    Ok(String::from_utf8_lossy(&output.stdout)
        .lines()
        .filter_map(|line| {
            let line = line.trim();
            let (owner, rest) = line.split_once(char::is_whitespace)?;
            let (pid, command) = rest.trim().split_once(char::is_whitespace)?;
            (owner == uid && command.trim() == executable.to_string_lossy())
                .then(|| pid.parse().ok())
                .flatten()
        })
        .collect())
}

#[cfg(target_os = "macos")]
fn stop(app: &Path) -> Result<()> {
    let domain = format!("gui/{}", unsafe { libc::getuid() });
    for label in [TRAY_LABEL, SERVER_LABEL] {
        let _ = Command::new("/bin/launchctl")
            .args(["bootout", &format!("{domain}/{label}")])
            .output();
    }
    for pid in gui_pids(app)? {
        unsafe {
            libc::kill(pid, libc::SIGTERM);
        }
    }
    for _ in 0..50 {
        if gui_pids(app)?.is_empty() {
            return Ok(());
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    anyhow::bail!("Закройте Gemini Local MCP и повторите установку")
}

#[cfg(target_os = "macos")]
fn launch(app: &Path) -> Result<()> {
    let home = PathBuf::from(std::env::var_os("HOME").context("HOME unavailable")?);
    let settings = home.join("Library/Application Support/Local Files Gemini");
    let logs = settings.join("logs");
    fs::create_dir_all(&logs)?;
    let agents = home.join("Library/LaunchAgents");
    fs::create_dir_all(&agents)?;
    let mut values = plist::Dictionary::new();
    values.insert("Label".into(), TRAY_LABEL.into());
    values.insert(
        "ProgramArguments".into(),
        plist::Value::Array(vec![
            app.join("Contents/MacOS/local-files")
                .to_string_lossy()
                .into_owned()
                .into(),
            "tray".into(),
        ]),
    );
    values.insert("RunAtLoad".into(), true.into());
    values.insert("LimitLoadToSessionType".into(), "Aqua".into());
    values.insert("ProcessType".into(), "Interactive".into());
    values.insert(
        "StandardOutPath".into(),
        logs.join("tray.stdout.log")
            .to_string_lossy()
            .into_owned()
            .into(),
    );
    values.insert(
        "StandardErrorPath".into(),
        logs.join("tray.stderr.log")
            .to_string_lossy()
            .into_owned()
            .into(),
    );
    let target = agents.join(format!("{TRAY_LABEL}.plist"));
    let mut temp = tempfile::NamedTempFile::new_in(&agents)?;
    plist::Value::Dictionary(values).to_writer_xml(&mut temp)?;
    temp.persist(&target)?;
    let domain = format!("gui/{}", unsafe { libc::getuid() });
    let _ = Command::new("/bin/launchctl")
        .args(["enable", &format!("{domain}/{TRAY_LABEL}")])
        .output()?;
    let result = Command::new("/bin/launchctl")
        .arg("bootstrap")
        .arg(domain)
        .arg(target)
        .output()?;
    anyhow::ensure!(
        result.status.success(),
        "Приложение установлено, но автозапуск не удалось включить. Откройте Gemini Local MCP из папки Applications."
    );
    Ok(())
}

#[cfg(not(target_os = "windows"))]
fn install(source: &Path, destination: &Path, _launch_after: bool) -> Result<()> {
    verify(source)?;
    anyhow::ensure!(
        destination.is_absolute() && destination.file_name().is_some(),
        "Select an absolute installation path"
    );
    let state = ensure_safe_destination(destination)?;
    let parent = destination
        .parent()
        .context("Invalid installation directory")?;
    fs::create_dir_all(parent)?;
    let stage = tempfile::Builder::new()
        .prefix(".gemini-local-mcp-install-")
        .tempdir_in(parent)?;
    let staged = stage.path().join(APP_NAME);
    copy_tree(source, &staged)?;
    verify(&staged)?;
    // The complete replacement is ready before the existing application is stopped.
    #[cfg(target_os = "macos")]
    if _launch_after {
        stop(destination)?;
    }
    match state {
        Existing::Missing => fs::rename(&staged, destination)?,
        Existing::Empty => {
            fs::remove_dir(destination)?;
            fs::rename(&staged, destination)?;
        }
        Existing::Ours => {
            let folder = tempfile::Builder::new()
                .prefix("Gemini Local MCP backup ")
                .tempdir_in(parent)?
                .keep();
            let backup = folder.join(destination.file_name().context("Invalid app name")?);
            fs::rename(destination, &backup)?;
            if let Err(error) = fs::rename(&staged, destination) {
                fs::rename(&backup, destination)?;
                let _ = fs::remove_dir(&folder);
                return Err(error.into());
            }
        }
    }
    #[cfg(target_os = "macos")]
    if _launch_after {
        launch(destination)?;
    }
    Ok(())
}

#[cfg(not(target_os = "windows"))]
fn run() -> Result<()> {
    anyhow::ensure!(cfg!(target_os = "macos"), "This installer is for macOS");
    let args: Vec<String> = std::env::args().skip(1).collect();
    let source = payload()?;
    if args == ["--check"] {
        verify(&source)?;
        println!("Installer payload verified; no settings or services changed.");
        return Ok(());
    }
    if args.len() == 3 && args[0] == "--install-to" && args[2] == "--no-launch" {
        install(&source, Path::new(&args[1]), false)?;
        println!("Installed without launching or changing user settings.");
        return Ok(());
    }
    anyhow::ensure!(
        args.is_empty(),
        "Usage: local-files-installer [--check | --install-to PATH --no-launch]"
    );
    let home = PathBuf::from(std::env::var_os("HOME").context("HOME unavailable")?);
    let destination = home.join("Applications").join(APP_NAME);
    let button = rfd::MessageDialog::new()
        .set_title("Установка Gemini Local MCP")
        .set_description(format!(
            "Gemini Local MCP {}\n\nПриложение будет установлено в:\n{}\n\nПри первом запуске выберите папки, настройте ваш HTTPS-туннель (например, Tailscale Funnel) и подключите коннектор в Gemini. Дистрибутив не содержит аккаунтов, ключей или подключённых папок.\n\nПри обновлении пользовательские настройки сохраняются.",
            env!("CARGO_PKG_VERSION"),
            destination.display()
        ))
        .set_buttons(rfd::MessageButtons::OkCancelCustom(
            "Установить".into(),
            "Отмена".into(),
        ))
        .show();
    if button != rfd::MessageDialogResult::Custom("Установить".into())
        && button != rfd::MessageDialogResult::Ok
    {
        return Ok(());
    }
    install(&source, &destination, true)?;
    rfd::MessageDialog::new()
        .set_title("Gemini Local MCP установлен")
        .set_description("Приложение запущено. Нажмите значок серверной стойки в верхней строке меню, настройте HTTPS-туннель и добавьте папки для Gemini.")
        .show();
    Ok(())
}

fn main() {
    #[cfg(target_os = "windows")]
    let result = installer_windows::run();
    #[cfg(not(target_os = "windows"))]
    let result = run();
    if let Err(error) = result {
        if std::env::args().len() > 1 {
            eprintln!("{error:#}");
        } else {
            rfd::MessageDialog::new()
                .set_title("Установка Gemini Local MCP")
                .set_level(rfd::MessageLevel::Error)
                .set_description(format!("{error:#}"))
                .show();
        }
        std::process::exit(1);
    }
}

#[cfg(all(test, not(target_os = "windows")))]
mod tests {
    use super::*;

    #[test]
    fn ensure_safe_destination_protects_foreign_apps_files_and_symlinks() -> Result<()> {
        let temp = tempfile::tempdir()?;

        let missing = temp.path().join("Gemini Local MCP.app");
        assert_eq!(ensure_safe_destination(&missing)?, Existing::Missing);

        let empty = temp.path().join("Empty.app");
        fs::create_dir(&empty)?;
        assert_eq!(ensure_safe_destination(&empty)?, Existing::Empty);

        let ours = temp.path().join("Ours.app");
        fs::create_dir_all(ours.join("Contents"))?;
        let mut dict = plist::Dictionary::new();
        dict.insert("CFBundleIdentifier".into(), BUNDLE_ID.into());
        plist::Value::Dictionary(dict).to_file_xml(ours.join("Contents/Info.plist"))?;
        assert_eq!(ensure_safe_destination(&ours)?, Existing::Ours);

        // Original Strigov Local MCP bundle must never be overwritten.
        let upstream = temp.path().join("Strigov Local MCP.app");
        fs::create_dir_all(upstream.join("Contents"))?;
        let mut up_dict = plist::Dictionary::new();
        up_dict.insert("CFBundleIdentifier".into(), "app.localfiles.desktop".into());
        plist::Value::Dictionary(up_dict).to_file_xml(upstream.join("Contents/Info.plist"))?;
        assert!(ensure_safe_destination(&upstream).is_err());

        // Plain non-empty folder, regular file, and symlink must all be rejected.
        let foreign_dir = temp.path().join("Foreign");
        fs::create_dir(&foreign_dir)?;
        fs::write(foreign_dir.join("note.txt"), "keep")?;
        assert!(ensure_safe_destination(&foreign_dir).is_err());

        let regular = temp.path().join("file.txt");
        fs::write(&regular, "x")?;
        assert!(ensure_safe_destination(&regular).is_err());

        #[cfg(unix)]
        {
            let link = temp.path().join("Link.app");
            std::os::unix::fs::symlink(&ours, &link)?;
            assert!(ensure_safe_destination(&link).is_err());
        }
        Ok(())
    }
}
