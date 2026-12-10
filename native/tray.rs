use crate::{
    config::{self, Config},
    connection::{self, Connection},
    http,
    service::{self, Health},
    vault::StoredSecrets,
};
use anyhow::{Context, Result};
use fs4::FileExt;
use std::{collections::HashMap, path::PathBuf, time::Duration};
use tao::{
    event::{Event, StartCause},
    event_loop::{ControlFlow, EventLoopBuilder},
};
use tray_icon::{
    Icon, TrayIcon, TrayIconBuilder,
    menu::{Menu, MenuEvent, MenuItem, PredefinedMenuItem, Submenu},
};
#[path = "nickname_dialog.rs"]
mod nickname_dialog;
#[path = "tray_art.rs"]
mod tray_art;

#[derive(Debug)]
enum UiEvent {
    Menu(MenuEvent),
    Health(Health),
    Action(std::result::Result<(), String>),
    Setup,
}

fn icon(disconnected: bool) -> Result<Icon> {
    Ok(Icon::from_rgba(
        tray_art::pixels(disconnected),
        tray_art::SIZE,
        tray_art::SIZE,
    )?)
}

fn alert(message: &str) {
    rfd::MessageDialog::new()
        .set_title("Gemini Local MCP")
        .set_description(message)
        .set_level(rfd::MessageLevel::Error)
        .show();
}

struct Ui {
    tray: TrayIcon,
    #[cfg(target_os = "macos")]
    _app_menu: Menu,
    icons: [Icon; 2],
    connected: bool,
    status: MenuItem,
    detail: MenuItem,
    folder_status: MenuItem,
    actions: HashMap<String, (String, String)>,
}

impl Ui {
    fn new(path: &std::path::Path) -> Result<Self> {
        // AppKit routes Command-key editing shortcuts through the application
        // menu, including in modal NSAlert fields. The tray menu is separate.
        #[cfg(target_os = "macos")]
        let app_menu = {
            let menu = Menu::new();
            let edit = Submenu::new("Правка", true);
            edit.append_items(&[
                &PredefinedMenuItem::undo(Some("Отменить")),
                &PredefinedMenuItem::redo(Some("Повторить")),
                &PredefinedMenuItem::separator(),
                &PredefinedMenuItem::cut(Some("Вырезать")),
                &PredefinedMenuItem::copy(Some("Копировать")),
                &PredefinedMenuItem::paste(Some("Вставить")),
                &PredefinedMenuItem::select_all(Some("Выделить всё")),
            ])?;
            menu.append(&edit)?;
            menu
        };
        let icons = [icon(true)?, icon(false)?];
        let builder = TrayIconBuilder::new()
            .with_icon(icons[0].clone())
            .with_tooltip("Gemini Local MCP — проверка состояния");
        #[cfg(target_os = "macos")]
        let builder = builder.with_icon_as_template(true);
        let tray = builder.build()?;
        let mut ui = Self {
            tray,
            #[cfg(target_os = "macos")]
            _app_menu: app_menu,
            icons,
            connected: false,
            status: MenuItem::new("Проверка состояния…", false, None),
            detail: MenuItem::new("", false, None),
            folder_status: MenuItem::new("", false, None),
            actions: HashMap::new(),
        };
        ui.rebuild(path)?;
        // Install only after fallible setup, and retain for the UI's lifetime.
        #[cfg(target_os = "macos")]
        ui._app_menu.init_for_nsapp();
        Ok(ui)
    }

    fn rebuild(&mut self, path: &std::path::Path) -> Result<()> {
        let config = Config::load(path)?;
        let conn = Connection::load(path)?;
        let configured = conn.is_some();
        let menu = Menu::new();
        menu.append_items(&[
            &self.status,
            &self.detail,
            &self.folder_status,
            &PredefinedMenuItem::separator(),
        ])?;
        for (id, label) in [
            ("start", "Запустить"),
            ("stop", "Остановить"),
            ("restart", "Перезапустить"),
        ] {
            menu.append(&MenuItem::with_id(id, label, true, None))?;
        }
        let connection_menu = Submenu::new("Подключение Gemini", true);
        if let Some(c) = &conn {
            connection_menu.append(&MenuItem::new(format!("MCP: {}", c.mcp_url()), false, None))?;
            connection_menu.append(&MenuItem::new(
                format!("Порт: 127.0.0.1:{}", c.port),
                false,
                None,
            ))?;
            connection_menu.append(&PredefinedMenuItem::separator())?;
        }
        for (id, title, enabled) in [
            ("setup", "Настроить URL и порт…", true),
            ("passcode", "Показать код доступа…", configured),
            ("rotate", "Сбросить сессии и сменить код…", configured),
            ("check_public", "Проверить /healthz в браузере…", configured),
            ("gemini", "Открыть Gemini…", true),
            ("tunnel_guide", "Инструкция по туннелю (Tailscale)…", true),
            ("disconnect", "Отключить подключение…", configured),
        ] {
            connection_menu.append(&MenuItem::with_id(id, title, enabled, None))?;
        }
        menu.append(&connection_menu)?;
        let folders = Submenu::new("Подключённые папки", true);
        self.actions.clear();
        for root in &config.roots {
            let available = root.path.is_dir();
            let label = format!(
                "{}{}",
                if available { "" } else { "⚠ " },
                root.display_name()
            );
            let item = Submenu::new(label, true);
            item.append(&MenuItem::new(root.path.to_string_lossy(), false, None))?;
            item.append(&MenuItem::new("Доступ только для чтения", false, None))?;
            for (action, label) in [
                ("rename", "Изменить прозвище…"),
                (
                    "open",
                    if cfg!(target_os = "macos") {
                        "Открыть в Finder"
                    } else {
                        "Открыть в проводнике"
                    },
                ),
                ("replace", "Выбрать другую папку…"),
                ("remove", "Отключить доступ"),
            ] {
                let id = format!("{action}:{}", root.id);
                self.actions
                    .insert(id.clone(), (action.into(), root.id.clone()));
                item.append(&MenuItem::with_id(id, label, true, None))?;
            }
            folders.append(&item)?;
        }
        if config.roots.is_empty() {
            folders.append(&MenuItem::new("Папки пока не подключены", false, None))?;
        }
        folders.append(&PredefinedMenuItem::separator())?;
        folders.append(&MenuItem::with_id("add", "Добавить папки…", true, None))?;
        menu.append(&PredefinedMenuItem::separator())?;
        menu.append(&folders)?;
        menu.append(&MenuItem::with_id("logs", "Открыть журнал", true, None))?;
        menu.append(&MenuItem::with_id(
            "about",
            "О Gemini Local MCP…",
            true,
            None,
        ))?;
        menu.append(&PredefinedMenuItem::separator())?;
        menu.append(&MenuItem::with_id(
            "quit",
            "Закрыть значок (сервер продолжит работу)",
            true,
            None,
        ))?;
        self.tray.set_menu(Some(Box::new(menu)));
        self.folder_status.set_text(format!(
            "Папок: {} · найдены: {}",
            config.roots.len(),
            config.roots.iter().filter(|r| r.path.is_dir()).count()
        ));
        Ok(())
    }

    fn health(&mut self, health: &Health, path: &std::path::Path) {
        let label = if health.connected {
            "Работает"
        } else if !health.live {
            "Отключён"
        } else {
            "Запуск…"
        };
        self.status.set_text(format!("Gemini Local MCP · {label}"));
        self.detail.set_text(&health.message);
        if self.connected != health.connected {
            let icon = Some(self.icons[usize::from(health.connected)].clone());
            #[cfg(target_os = "macos")]
            let changed = self.tray.set_icon_with_as_template(icon, true);
            #[cfg(not(target_os = "macos"))]
            let changed = self.tray.set_icon(icon);
            if changed.is_ok() {
                self.connected = health.connected;
            }
        }
        let _ = self
            .tray
            .set_tooltip(Some(format!("Gemini Local MCP · {label}")));
        if let Ok(c) = Config::load(path) {
            self.folder_status.set_text(format!(
                "Папок: {} · найдены: {}",
                c.roots.len(),
                c.roots.iter().filter(|r| r.path.is_dir()).count()
            ));
        }
    }

    fn configure(&mut self, path: &std::path::Path) -> Result<()> {
        let old = Connection::load(path).ok().flatten();
        let initial_url = old.as_ref().map(|c| c.public_url.as_str()).unwrap_or("");
        let Some(raw_url) = nickname_dialog::text(
            "Публичный HTTPS URL туннеля",
            "Скопируйте готовый HTTPS URL целиком из вывода Tailscale Funnel (или Cloudflare Tunnel) и вставьте сюда (⌘V / Ctrl+V). Вбивать адрес вручную не нужно.",
            initial_url,
            Some("https://имя-устройства.tailxxxxx.ts.net"),
            false,
        )?
        else {
            return Ok(());
        };
        let trimmed = raw_url.trim().trim_end_matches('/');
        let url = trimmed.strip_suffix("/mcp").unwrap_or(trimmed);
        let initial_port = old
            .as_ref()
            .map(|c| c.port.to_string())
            .unwrap_or_else(|| http::DEFAULT_PORT.to_string());
        let Some(port_raw) = nickname_dialog::text(
            "Локальный порт",
            "Локальный порт на 127.0.0.1, на который проксирует туннель (обычно 8787).",
            &initial_port,
            Some("8787"),
            false,
        )?
        else {
            return Ok(());
        };
        let port: u16 = port_raw
            .trim()
            .parse()
            .context("Укажите номер порта от 1 до 65535")?;

        let existing_secrets = old
            .as_ref()
            .and_then(|c| StoredSecrets::load(&c.credential_id).ok().map(|s| (c, s)));
        let (next, secrets, is_new_secret) = match existing_secrets {
            Some((prev, secrets)) => (
                Connection::with_credential_id(url, port, prev.credential_id.clone())?,
                secrets,
                false,
            ),
            None => (
                Connection::new(url, port)?,
                StoredSecrets::generate()?,
                true,
            ),
        };

        let folders = Config::load(path)?;
        let names = folders
            .roots
            .iter()
            .map(|r| r.display_name())
            .collect::<Vec<_>>()
            .join(", ");
        let description = format!(
            "MCP URL: {}\nЛокальный порт: 127.0.0.1:{}\n\nДоступ только для чтения к папкам: {}.\nПапки можно добавлять и отключать в любой момент — они становятся доступны сразу, без перезапуска.\n\nУбедитесь, что ваш туннель проксирует этот HTTPS URL на 127.0.0.1:{}.",
            next.mcp_url(),
            next.port,
            if names.is_empty() {
                "пока ни одной"
            } else {
                &names
            },
            next.port
        );
        if rfd::MessageDialog::new()
            .set_title("Сохранить и запустить сервер?")
            .set_description(description)
            .set_buttons(rfd::MessageButtons::OkCancel)
            .show()
            != rfd::MessageDialogResult::Ok
        {
            return Ok(());
        }

        if is_new_secret {
            secrets.save(&next.credential_id)?;
        }
        // Roll back the new vault entry only if saving connection.json did not commit.
        let persisted = (|| -> Result<()> {
            service::control("stop", path)?;
            next.save(path)?;
            Ok(())
        })();
        if let Err(error) = persisted {
            if is_new_secret {
                let _ = crate::vault::delete(&next.credential_id);
            }
            return Err(error);
        }
        if is_new_secret
            && let Some(old) = old
            && old.credential_id != next.credential_id
        {
            let _ = crate::vault::delete(&old.credential_id);
        }
        self.rebuild(path)?;
        service::control("start", path)?;
        self.health(&service::health(path), path);
        nickname_dialog::show_copyable(
            "Сервер запущен",
            "В gemini.google.com откройте Customize → Connectors → + Custom и вставьте MCP URL и код доступа (текст ниже можно выделить и скопировать):",
            &format!("{}\n{}", next.mcp_url(), secrets.passcode),
        )?;
        Ok(())
    }

    fn show_passcode(&self, path: &std::path::Path) -> Result<()> {
        let conn = Connection::load(path)?.context("Сначала настройте подключение к Gemini")?;
        let secrets = StoredSecrets::load(&conn.credential_id)?;
        nickname_dialog::show_copyable(
            "Данные для подключения Gemini",
            &format!(
                "Локальный порт: 127.0.0.1:{}\nПуть в Gemini: Customize → Connectors → + Custom\n(Выделите и скопируйте MCP URL или код ниже):",
                conn.port
            ),
            &format!("{}\n{}", conn.mcp_url(), secrets.passcode),
        )?;
        Ok(())
    }

    fn rotate_sessions(&mut self, path: &std::path::Path) -> Result<()> {
        let conn = Connection::load(path)?.context("Сначала настройте подключение к Gemini")?;
        if rfd::MessageDialog::new()
            .set_title("Сбросить сессии и сменить код?")
            .set_description("Все ранее выданные токены доступа будут мгновенно отозваны, и появится новый код доступа. В Gemini достаточно будет нажать «Переподключить» и ввести новый код.")
            .set_buttons(rfd::MessageButtons::OkCancel)
            .show()
            != rfd::MessageDialogResult::Ok
        {
            return Ok(());
        }
        let current = StoredSecrets::load(&conn.credential_id)?;
        let rotated = current.rotate_sessions()?;
        // Fail-closed order: stop active server before saving new secrets and restarting.
        service::control("stop", path)?;
        rotated.save(&conn.credential_id)?;
        service::control("start", path)?;
        self.health(&service::health(path), path);
        nickname_dialog::show_copyable(
            "Сессии сброшены",
            "Старые токены отозваны. Скопируйте новый код доступа для переподключения в Gemini:",
            &rotated.passcode,
        )?;
        Ok(())
    }

    fn menu(&mut self, id: &str, path: &std::path::Path) -> Result<()> {
        if id == "about" {
            rfd::MessageDialog::new()
                .set_title(concat!("Gemini Local MCP ", env!("CARGO_PKG_VERSION")))
                .set_description("Файлы для веб-чата Gemini (форк Strigov Local MCP, MIT)\n\nТолько чтение выбранных вами папок через MCP Streamable HTTP + OAuth 2.1.\n\nСерверная стойка: локальный сервер работает.\nПеречёркнутая стойка: сервер остановлен или не настроен.\n\nЗакрытие значка не останавливает фоновую службу.")
                .show();
            return Ok(());
        }
        if id == "logs" {
            let logs = connection::path(path, "logs")?;
            std::fs::create_dir_all(&logs)?;
            return service::open(&logs);
        }
        match id {
            "setup" => return self.configure(path),
            "passcode" => return self.show_passcode(path),
            "rotate" => return self.rotate_sessions(path),
            "check_public" => {
                let conn =
                    Connection::load(path)?.context("Сначала настройте подключение к Gemini")?;
                return service::open_url(&conn.health_url());
            }
            "gemini" => return service::open_url(connection::GEMINI_SETTINGS),
            "tunnel_guide" => return service::open_url(connection::TUNNEL_GUIDE),
            "disconnect" => {
                if rfd::MessageDialog::new()
                    .set_title("Отключить подключение?")
                    .set_description("Сервер будет остановлен, автозапуск удалён, а секреты и код доступа удалены из системного хранилища. Список папок сохранится.")
                    .set_buttons(rfd::MessageButtons::OkCancel)
                    .show()
                    == rfd::MessageDialogResult::Ok
                {
                    service::disconnect(path)?;
                    self.rebuild(path)?;
                    self.health(&service::health(path), path);
                }
                return Ok(());
            }
            _ => {}
        }
        if id == "add" {
            if let Some(folders) = rfd::FileDialog::new()
                .set_title("Выберите папки для чтения в Gemini (можно несколько)")
                .pick_folders()
            {
                let mut c = Config::load(path)?;
                let mut added = 0usize;
                let mut first_err: Option<anyhow::Error> = None;
                for folder in folders {
                    match c.add(&folder) {
                        Ok(()) => added += 1,
                        Err(e) => {
                            if first_err.is_none() {
                                first_err = Some(e);
                            }
                        }
                    }
                }
                if added > 0 {
                    c.save(path)?;
                    self.rebuild(path)?;
                } else if let Some(err) = first_err {
                    return Err(err);
                }
            }
            return Ok(());
        }
        if let Some((action, root_id)) = self.actions.get(id).cloned() {
            let mut c = Config::load(path)?;
            let root = c
                .roots
                .iter()
                .find(|r| r.id == root_id)
                .context("Папка уже отключена")?
                .clone();
            match action.as_str() {
                "open" => service::open(&root.path)?,
                "rename" => {
                    let mut value = root.display_name();
                    while let Some(nickname) = nickname_dialog::prompt(&value)? {
                        // The modal dialog can stay open while another process updates the config.
                        c = Config::load(path)?;
                        match c.rename(&root_id, &nickname) {
                            Ok(()) => {
                                c.save(path)?;
                                self.rebuild(path)?;
                                break;
                            }
                            Err(e) => {
                                alert(&e.to_string());
                                value = nickname;
                            }
                        }
                    }
                }
                "remove" => {
                    c.roots.retain(|r| r.id != root_id);
                    c.save(path)?;
                    self.rebuild(path)?;
                }
                "replace" => {
                    if let Some(folder) = rfd::FileDialog::new()
                        .set_directory(&root.path)
                        .set_title("Выбрать другую папку")
                        .pick_folder()
                    {
                        c = Config::load(path)?;
                        // A different folder must not inherit old document IDs.
                        c.add(&folder)?;
                        c.roots.retain(|r| r.id != root_id);
                        c.save(path)?;
                        self.rebuild(path)?;
                    }
                }
                _ => {}
            }
        }
        Ok(())
    }
}

pub fn run(path: PathBuf) -> Result<()> {
    config::initialize(&path)?;
    let lock_path = path.with_extension("tray.lock");
    let lock = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(lock_path)?;
    match FileExt::try_lock(&lock) {
        Ok(()) => {}
        Err(fs4::TryLockError::WouldBlock) => return Ok(()),
        Err(e) => return Err(anyhow::anyhow!("Cannot lock tray instance: {e}")),
    }
    // Hold the file lock for the entire event loop, including the diverging run call.
    let events = EventLoopBuilder::<UiEvent>::with_user_event().build();
    #[cfg(target_os = "macos")]
    let events = {
        use tao::platform::macos::{ActivationPolicy, EventLoopExtMacOS};
        let mut events = events;
        events.set_activation_policy(ActivationPolicy::Accessory);
        events
    };
    let proxy = events.create_proxy();
    MenuEvent::set_event_handler(Some(move |event| {
        let _ = proxy.send_event(UiEvent::Menu(event));
    }));
    let proxy = events.create_proxy();
    let health_path = path.clone();
    std::thread::Builder::new()
        .name("connection-health".into())
        .spawn(move || {
            loop {
                if proxy
                    .send_event(UiEvent::Health(service::health(&health_path)))
                    .is_err()
                {
                    break;
                }
                std::thread::sleep(Duration::from_secs(5));
            }
        })?;
    let action_proxy = events.create_proxy();
    let setup_proxy = events.create_proxy();
    let mut ui: Option<Ui> = None;
    events.run(move |event, _, flow| {
        let _keep_lock = &lock;
        *flow = ControlFlow::Wait;
        match event {
            Event::NewEvents(StartCause::Init) => match Ui::new(&path) {
                Ok(v) => {
                    ui = Some(v);
                    if Connection::load(&path).ok().flatten().is_none()
                        && !connection::path(&path, "welcome.seen").is_ok_and(|p| p.exists())
                    {
                        let _ = setup_proxy.send_event(UiEvent::Setup);
                    } else if Connection::load(&path).ok().flatten().is_some() {
                        let proxy = action_proxy.clone();
                        let folders = path.clone();
                        std::thread::spawn(move || {
                            let result =
                                service::control("start", &folders).map_err(|e| e.to_string());
                            let _ = proxy.send_event(UiEvent::Action(result));
                        });
                    }
                }
                Err(e) => {
                    alert(&e.to_string());
                    *flow = ControlFlow::Exit;
                }
            },
            Event::UserEvent(UiEvent::Health(health)) => {
                if let Some(ui) = ui.as_mut() {
                    ui.health(&health, &path);
                }
            }
            Event::UserEvent(UiEvent::Action(Err(error))) => alert(&error),
            Event::UserEvent(UiEvent::Setup) => {
                if let Some(ui) = ui.as_mut() {
                    if let Ok(marker) = connection::path(&path, "welcome.seen") {
                        let _ = connection::atomic_write(&marker, b"1");
                    }
                    let tray_location = if cfg!(target_os = "macos") {
                        "в верхней строке меню (справа возле часов)"
                    } else {
                        "в системном трее (возле часов)"
                    };
                    rfd::MessageDialog::new()
                        .set_title("Добро пожаловать в Gemini Local MCP")
                        .set_description(format!(
                            "У приложения нет отдельного окна — всё управление через значок серверной стойки {tray_location}.\n\n1. Включите HTTPS-туннель на порт 8787 (например, через Tailscale Funnel) и скопируйте выданный HTTPS URL.\n2. Нажмите значок стойки → «Подключение Gemini» → «Настроить URL и порт…» и вставьте скопированный URL целиком.\n3. В gemini.google.com откройте Customize → Connectors → + Custom и вставьте MCP URL и код доступа.\n4. В меню «Подключённые папки» → «Добавить папки…» выберите нужные папки (можно сразу несколько). Папки можно добавлять и отключать в любой момент — они становятся доступны сразу, без перезапуска."
                        ))
                        .show();
                    let _ = ui.rebuild(&path);
                }
            }
            Event::UserEvent(UiEvent::Menu(event)) => {
                if let Some(ui) = ui.as_mut() {
                    let id = event.id.0.as_str();
                    if id == "quit" {
                        *flow = ControlFlow::Exit;
                        return;
                    }
                    if matches!(id, "start" | "stop" | "restart") {
                        ui.status.set_text("Gemini Local MCP · применяем…");
                        let action = id.to_owned();
                        let proxy = action_proxy.clone();
                        let folders = path.clone();
                        std::thread::spawn(move || {
                            let r =
                                service::control(&action, &folders).map_err(|e| e.to_string());
                            let _ = proxy.send_event(UiEvent::Action(r));
                        });
                        return;
                    }
                    if let Err(e) = ui.menu(id, &path) {
                        alert(&e.to_string());
                    }
                }
            }
            _ => {}
        }
    })
}
