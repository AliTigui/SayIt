//! egui desktop shell. Pure Rust UI; no webview/DOM/Node.

use std::path::PathBuf;
use std::sync::mpsc;
use std::thread;
use std::time::{SystemTime, UNIX_EPOCH};

use egui::{
    Align, Button, CentralPanel, Color32, Context, FontFamily, FontId, Frame, Layout, Margin,
    Panel, RichText, ScrollArea, Stroke, TextEdit, TextStyle, Ui, Visuals, vec2,
};
use p2p_chat::{MessengerController, parse_address_for_mode, parse_peer_id};
use p2p_core::AppInfo;
use p2p_identity::Identity;
use p2p_network::TransportPrivacyMode;
use p2p_storage::{Session, StorageError, Vault};
#[cfg(feature = "native")]
use rfd::FileDialog;
use zeroize::Zeroize;

use crate::model::{
    NetworkInfo, NetworkOptions, Theme, UnlockedInfo, VaultOperation, VaultState,
    contact_trust_rows, file_picker_hint, file_send_summary, network_settings_details, next_theme,
    route_status_label, runtime_banner, security_rows_with_scanner,
};

#[derive(Debug, Clone, Copy)]
struct Palette {
    primary: Color32,
    on_primary: Color32,
    primary_soft: Color32,
    bg: Color32,
    panel: Color32,
    card: Color32,
    line: Color32,
    text: Color32,
    muted: Color32,
    danger: Color32,
    warn: Color32,
}

const DARK: Palette = Palette {
    primary: Color32::from_rgb(124, 156, 255),
    on_primary: Color32::from_rgb(15, 23, 42),
    primary_soft: Color32::from_rgb(44, 58, 94),
    bg: Color32::from_rgb(16, 18, 24),
    panel: Color32::from_rgb(24, 27, 36),
    card: Color32::from_rgb(32, 36, 48),
    line: Color32::from_rgb(58, 64, 82),
    text: Color32::from_rgb(236, 239, 245),
    muted: Color32::from_rgb(162, 170, 186),
    danger: Color32::from_rgb(255, 122, 122),
    warn: Color32::from_rgb(255, 198, 109),
};

const LIGHT: Palette = Palette {
    primary: Color32::from_rgb(58, 92, 204),
    on_primary: Color32::WHITE,
    primary_soft: Color32::from_rgb(225, 232, 255),
    bg: Color32::from_rgb(244, 246, 251),
    panel: Color32::from_rgb(255, 255, 255),
    card: Color32::from_rgb(249, 250, 253),
    line: Color32::from_rgb(214, 220, 232),
    text: Color32::from_rgb(28, 33, 45),
    muted: Color32::from_rgb(93, 103, 122),
    danger: Color32::from_rgb(198, 60, 60),
    warn: Color32::from_rgb(176, 112, 16),
};

fn palette(theme: Theme) -> Palette {
    match theme {
        Theme::Dark => DARK,
        Theme::Light => LIGHT,
    }
}

fn apply_style(ctx: &Context, p: Palette) {
    let mut v = Visuals::dark();
    if p.bg == LIGHT.bg {
        v = Visuals::light();
    }
    v.panel_fill = p.bg;
    v.window_fill = p.panel;
    v.extreme_bg_color = p.card;
    v.faint_bg_color = p.card;
    v.widgets.noninteractive.bg_fill = p.card;
    v.widgets.inactive.bg_fill = p.card;
    v.widgets.hovered.bg_fill = p.primary_soft;
    v.widgets.active.bg_fill = p.primary;
    v.widgets.inactive.fg_stroke = Stroke::new(1.0, p.text);
    v.widgets.noninteractive.fg_stroke = Stroke::new(1.0, p.text);
    v.selection.bg_fill = p.primary_soft;
    v.selection.stroke = Stroke::new(1.0, p.primary);
    ctx.set_visuals(v);
    ctx.all_styles_mut(|style| {
        style.spacing.item_spacing = vec2(10.0, 8.0);
        style.spacing.button_padding = vec2(14.0, 8.0);
        style.text_styles.insert(
            TextStyle::Heading,
            FontId::new(28.0, FontFamily::Proportional),
        );
        style
            .text_styles
            .insert(TextStyle::Body, FontId::new(15.0, FontFamily::Proportional));
        style.text_styles.insert(
            TextStyle::Button,
            FontId::new(14.0, FontFamily::Proportional),
        );
        style.text_styles.insert(
            TextStyle::Small,
            FontId::new(12.0, FontFamily::Proportional),
        );
        style.text_styles.insert(
            TextStyle::Monospace,
            FontId::new(13.0, FontFamily::Monospace),
        );
    });
}

fn card<R>(ui: &mut Ui, p: Palette, add: impl FnOnce(&mut Ui) -> R) -> R {
    Frame::new()
        .fill(p.card)
        .stroke(Stroke::new(1.0, p.line))
        .corner_radius(14.0)
        .inner_margin(Margin::same(16))
        .show(ui, add)
        .inner
}

fn primary_button(ui: &mut Ui, p: Palette, label: &str) -> bool {
    ui.add(
        Button::new(RichText::new(label).color(p.on_primary).strong())
            .fill(p.primary)
            .stroke(Stroke::NONE)
            .corner_radius(10.0),
    )
    .clicked()
}

fn ghost_button(ui: &mut Ui, p: Palette, label: &str) -> bool {
    ui.add(
        Button::new(RichText::new(label).color(p.text))
            .fill(p.panel)
            .stroke(Stroke::new(1.0, p.line))
            .corner_radius(10.0),
    )
    .clicked()
}

fn danger_button(ui: &mut Ui, label: &str) -> bool {
    ui.add(
        Button::new(RichText::new(label).color(Color32::WHITE).strong())
            .fill(Color32::from_rgb(170, 52, 52))
            .stroke(Stroke::NONE)
            .corner_radius(10.0),
    )
    .clicked()
}

fn muted(ui: &mut Ui, p: Palette, text: impl Into<String>) {
    ui.label(RichText::new(text.into()).color(p.muted).size(13.0));
}

fn err_text(ui: &mut Ui, p: Palette, text: impl Into<String>) {
    ui.label(RichText::new(text.into()).color(p.danger));
}

enum VaultAction {
    Create {
        username: String,
        password: String,
        duress_password: Option<String>,
        expires_at_unix: i64,
    },
    Unlock {
        password: String,
    },
}

struct VaultOutcome {
    operation: VaultOperation,
    result: Result<Session, StorageError>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Screen {
    Chats,
    Contacts,
    Groups,
    Files,
    Profile,
    Settings,
}

impl Screen {
    fn label(self) -> &'static str {
        match self {
            Self::Chats => "Chats",
            Self::Contacts => "Contacts",
            Self::Groups => "Groups",
            Self::Files => "Files",
            Self::Profile => "Profile",
            Self::Settings => "Settings",
        }
    }
    fn all() -> [Screen; 6] {
        [
            Self::Chats,
            Self::Contacts,
            Self::Groups,
            Self::Files,
            Self::Profile,
            Self::Settings,
        ]
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AutoDeleteChoice {
    Never,
    Hours1,
    Hours24,
    Days7,
    Days30,
}

impl AutoDeleteChoice {
    fn label(self) -> &'static str {
        match self {
            Self::Never => "Never",
            Self::Hours1 => "1 hour",
            Self::Hours24 => "24 hours",
            Self::Days7 => "7 days",
            Self::Days30 => "30 days",
        }
    }
    fn seconds(self) -> Option<i64> {
        match self {
            Self::Never => None,
            Self::Hours1 => Some(3600),
            Self::Hours24 => Some(24 * 3600),
            Self::Days7 => Some(7 * 24 * 3600),
            Self::Days30 => Some(30 * 24 * 3600),
        }
    }
}

pub struct MessengerApp {
    info: AppInfo,
    vault: Vault,
    session: Option<Session>,
    state: VaultState,
    receiver: mpsc::Receiver<VaultOutcome>,
    sender: mpsc::Sender<VaultOutcome>,
    chat: Option<MessengerController>,
    chat_error: Option<String>,
    screen: Screen,
    theme: Theme,

    // vault/create form
    username: String,
    password: String,
    confirm_password: String,
    duress_password: String,
    confirm_duress_password: String,
    auto_delete: AutoDeleteChoice,
    form_error: Option<String>,

    // unlocked UI state
    peer_address: String,
    contact_peer_id: String,
    contact_uri_input: String,
    message_text: String,
    channel_name: String,
    network_options: NetworkOptions,
    delete_confirm: String,
    show_delete_confirm: bool,
    profile_notice: Option<String>,
    profile_current_password: String,
    profile_new_duress: String,
    profile_confirm_duress: String,
}

impl MessengerApp {
    pub fn new(info: AppInfo) -> Result<Self, StorageError> {
        let vault = Vault::open(vault_directory())?;
        let state = if vault.exists() {
            VaultState::Locked
        } else {
            VaultState::Missing
        };
        let (sender, receiver) = mpsc::channel();
        Ok(Self {
            info,
            vault,
            session: None,
            state,
            receiver,
            sender,
            chat: None,
            chat_error: None,
            screen: Screen::Chats,
            theme: Theme::Dark,
            username: String::new(),
            password: String::new(),
            confirm_password: String::new(),
            duress_password: String::new(),
            confirm_duress_password: String::new(),
            auto_delete: AutoDeleteChoice::Never,
            form_error: None,
            peer_address: String::new(),
            contact_peer_id: String::new(),
            contact_uri_input: String::new(),
            message_text: String::new(),
            channel_name: String::new(),
            network_options: NetworkOptions::default(),
            delete_confirm: String::new(),
            show_delete_confirm: false,
            profile_notice: None,
            profile_current_password: String::new(),
            profile_new_duress: String::new(),
            profile_confirm_duress: String::new(),
        })
    }

    pub fn session(&self) -> Option<&Session> {
        self.session.as_ref()
    }

    pub fn vault_state(&self) -> &VaultState {
        &self.state
    }
}
impl MessengerApp {
    fn poll_worker(&mut self) {
        while let Ok(outcome) = self.receiver.try_recv() {
            match outcome.result {
                Ok(session) => {
                    self.session = Some(session);
                    if let Err(error) = self.start_chat() {
                        self.chat = None;
                        self.state = VaultState::Failed {
                            operation: outcome.operation,
                            message: error.clone(),
                        };
                        self.chat_error = Some(error);
                        self.session = None;
                    } else {
                        let info = self.unlocked_info().expect("session exists");
                        self.state = VaultState::Unlocked(info);
                        self.form_error = None;
                        self.chat_error = None;
                    }
                }
                Err(error) => {
                    let message = match error {
                        StorageError::DuressTriggered => "Duress password entered. Local vault data was removed as a best-effort local wipe.".to_owned(),
                        StorageError::VaultExpired => "Vault auto-delete expiry passed. Local vault data was removed as a best-effort local wipe.".to_owned(),
                        other => other.to_string(),
                    };
                    self.state = VaultState::Failed {
                        operation: outcome.operation,
                        message,
                    };
                    self.session = None;
                    self.chat = None;
                }
            }
            self.password.zeroize();
            self.confirm_password.zeroize();
        }
    }

    fn poll_chat(&mut self) {
        if let Some(chat) = self.chat.as_mut() {
            chat.poll();
            if let Some(err) = chat.last_error().map(str::to_owned) {
                self.chat_error = Some(err);
            }
        }
    }

    fn unlocked_info(&self) -> Option<UnlockedInfo> {
        let session = self.session.as_ref()?;
        let identity = session.identity();
        let peer_id = identity.peer_id().to_string();
        let fingerprint = identity.fingerprint().to_string();
        Some(UnlockedInfo {
            profile_id: short(&peer_id, 24),
            peer_id,
            fingerprint,
            kdf_summary: format!(
                "Argon2id {} MiB, t={}, p={}",
                session.kdf_params().memory_kib / 1024,
                session.kdf_params().iterations,
                session.kdf_params().parallelism
            ),
        })
    }

    fn start_chat(&mut self) -> Result<(), String> {
        let session = self
            .session
            .as_ref()
            .ok_or_else(|| "vault is locked".to_owned())?;
        let identity = session.identity().clone();
        let config = self
            .network_options
            .to_config()
            .map_err(|e| e.to_string())?;
        let controller = MessengerController::start_with_control_log(
            &identity,
            config,
            session.try_clone().map_err(|e| e.to_string())?,
        )
        .map_err(|e| e.to_string())?;
        self.chat = Some(controller);
        Ok(())
    }

    fn spawn_vault_action(&mut self, op: VaultOperation, action: VaultAction) {
        if matches!(self.state, VaultState::Busy(_)) {
            return;
        }
        self.state = VaultState::Busy(op);
        self.form_error = None;
        let vault = self.vault.clone();
        let tx = self.sender.clone();
        thread::spawn(move || {
            let result = match action {
                VaultAction::Create {
                    username,
                    password,
                    duress_password,
                    expires_at_unix,
                } => Identity::generate()
                    .map_err(StorageError::from)
                    .and_then(|id| {
                        vault.create_with_options(
                            &username,
                            &password,
                            &id,
                            duress_password.as_deref(),
                            expires_at_unix,
                        )
                    }),
                VaultAction::Unlock { password } => vault.unlock(&password),
            };
            let _ = tx.send(VaultOutcome {
                operation: op,
                result,
            });
        });
    }

    fn network_info(&self) -> Option<NetworkInfo> {
        self.chat.as_ref().map(|chat| {
            let privacy = chat.network_privacy_status().clone();
            let tor = privacy
                .transport_mode
                .is_managed_tor()
                .then(|| chat.network_tor_status());
            NetworkInfo {
                connection: chat.connection_state().description(),
                listen_addresses: chat
                    .listen_addresses()
                    .iter()
                    .map(|address| address.to_string())
                    .collect(),
                connected_peers: chat.connection_state().connected_count(),
                privacy,
                tor,
            }
        })
    }

    fn lock(&mut self) {
        self.chat = None;
        self.session = None;
        self.state = if self.vault.exists() {
            VaultState::Locked
        } else {
            VaultState::Missing
        };
        self.message_text.clear();
        self.peer_address.clear();
        self.contact_peer_id.clear();
        self.contact_uri_input.clear();
        self.show_delete_confirm = false;
        self.delete_confirm.clear();
        self.password.zeroize();
        self.confirm_password.zeroize();
        self.duress_password.zeroize();
        self.confirm_duress_password.zeroize();
        self.profile_current_password.zeroize();
        self.profile_new_duress.zeroize();
        self.profile_confirm_duress.zeroize();
    }

    fn delete_account(&mut self) {
        if self.delete_confirm.trim() != "DELETE" {
            self.form_error = Some("Type DELETE to confirm account deletion.".to_owned());
            return;
        }
        let result = if let Some(session) = self.session.take() {
            session.destroy()
        } else {
            self.vault.wipe()
        };
        self.chat = None;
        self.show_delete_confirm = false;
        self.delete_confirm.clear();
        match result {
            Ok(()) => {
                self.state = VaultState::Missing;
                self.form_error = None;
                self.profile_notice = Some("Local vault data was removed with best-effort overwrite. This is not a secure-erasure guarantee on SSD/CoW/journaling/snapshot storage.".to_owned());
            }
            Err(e) => {
                self.state = VaultState::Failed {
                    operation: VaultOperation::Unlocking,
                    message: e.to_string(),
                };
            }
        }
    }

    fn render_top(&mut self, ui: &mut Ui, p: Palette) {
        Panel::top("top")
            .frame(
                Frame::new()
                    .fill(p.panel)
                    .stroke(Stroke::new(1.0, p.line))
                    .inner_margin(Margin::symmetric(16, 10)),
            )
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new("P2P Messenger")
                            .size(22.0)
                            .strong()
                            .color(p.text),
                    );
                    ui.label(RichText::new("local-first").color(p.muted));
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if ghost_button(
                            ui,
                            p,
                            if self.theme == Theme::Dark {
                                "Light"
                            } else {
                                "Dark"
                            },
                        ) {
                            self.theme = next_theme(self.theme);
                        }
                        if self.session.is_some() && ghost_button(ui, p, "Lock") {
                            self.lock();
                        }
                        if let Some(info) = self.unlocked_info() {
                            ui.label(
                                RichText::new(short(&info.peer_id, 18))
                                    .monospace()
                                    .color(p.muted),
                            );
                        }
                    });
                });
            });
    }

    fn render_nav(&mut self, ui: &mut Ui, p: Palette) {
        if self.session.is_none() {
            return;
        }
        Panel::left("nav")
            .resizable(false)
            .exact_size(190.0)
            .frame(
                Frame::new()
                    .fill(p.panel)
                    .stroke(Stroke::new(1.0, p.line))
                    .inner_margin(Margin::same(12)),
            )
            .show(ui, |ui| {
                ui.add_space(6.0);
                for screen in Screen::all() {
                    let selected = self.screen == screen;
                    let label = RichText::new(screen.label()).color(if selected {
                        p.on_primary
                    } else {
                        p.text
                    });
                    let btn = Button::new(label)
                        .fill(if selected { p.primary } else { p.panel })
                        .stroke(Stroke::new(1.0, if selected { p.primary } else { p.line }))
                        .corner_radius(10.0);
                    if ui.add_sized([166.0, 34.0], btn).clicked() {
                        self.screen = screen;
                    }
                    ui.add_space(4.0);
                }
                ui.add_space(12.0);
                muted(
                    ui,
                    p,
                    "No central servers. Your vault stays local on this device.",
                );
            });
    }

    pub fn render(&mut self, ui: &mut Ui) {
        let p = palette(self.theme);
        apply_style(ui.ctx(), p);
        self.poll_worker();
        self.poll_chat();
        self.render_top(ui, p);
        self.render_nav(ui, p);
        CentralPanel::default()
            .frame(Frame::new().fill(p.bg).inner_margin(Margin::same(20)))
            .show(ui, |ui| {
                ScrollArea::vertical().show(ui, |ui| {
                    self.render_body(ui, p);
                });
            });
    }

    fn render_body(&mut self, ui: &mut Ui, p: Palette) {
        if let Some(note) = self.profile_notice.clone() {
            card(ui, p, |ui| {
                ui.label(RichText::new(note).color(p.warn));
            });
            ui.add_space(8.0);
        }
        match self.state.clone() {
            VaultState::Missing => self.render_create(ui, p),
            VaultState::Locked => self.render_unlock(ui, p),
            VaultState::Busy(op) => {
                card(ui, p, |ui| {
                    ui.heading(match op {
                        VaultOperation::Creating => "Creating vault...",
                        VaultOperation::Unlocking => "Unlocking vault...",
                    });
                    muted(
                        ui,
                        p,
                        "Argon2id runs on a worker thread. The UI stays responsive.",
                    );
                });
            }
            VaultState::Failed { message, .. } => {
                self.render_failure(ui, p, &message);
            }
            VaultState::Unlocked(_) => self.render_unlocked(ui, p),
        }
    }

    fn render_failure(&mut self, ui: &mut Ui, p: Palette, message: &str) {
        card(ui, p, |ui| {
            ui.heading("Vault action failed");
            err_text(ui, p, message);
            ui.add_space(8.0);
            if ghost_button(ui, p, "Back") {
                self.state = if self.vault.exists() {
                    VaultState::Locked
                } else {
                    VaultState::Missing
                };
                self.chat = None;
                self.session = None;
            }
        });
    }

    fn render_create(&mut self, ui: &mut Ui, p: Palette) {
        card(ui, p, |ui| {
            ui.heading("Create your local vault");
            muted(
                ui,
                p,
                "Your account is device-local. Only a password is required. You can add an optional duress password and auto-delete timer.",
            );
            ui.add_space(10.0);
            ui.label("Profile name");
            ui.add(TextEdit::singleline(&mut self.username).desired_width(320.0));
            ui.label("Password");
            ui.add(
                TextEdit::singleline(&mut self.password)
                    .password(true)
                    .desired_width(320.0),
            );
            ui.label("Confirm password");
            ui.add(
                TextEdit::singleline(&mut self.confirm_password)
                    .password(true)
                    .desired_width(320.0),
            );
            ui.add_space(6.0);
            ui.label(RichText::new("Optional protection").strong());
            ui.label("Duress password (deletes local vault data when entered)");
            ui.add(
                TextEdit::singleline(&mut self.duress_password)
                    .password(true)
                    .desired_width(320.0),
            );
            ui.label("Confirm duress password");
            ui.add(
                TextEdit::singleline(&mut self.confirm_duress_password)
                    .password(true)
                    .desired_width(320.0),
            );
            muted(
                ui,
                p,
                "Best-effort local wipe only; not a secure-erasure guarantee on SSD/CoW/journaling/snapshots.",
            );
            ui.add_space(4.0);
            ui.label("Auto-delete vault after");
            egui::ComboBox::from_id_salt("auto_delete_create")
                .selected_text(self.auto_delete.label())
                .show_ui(ui, |ui| {
                    for choice in [
                        AutoDeleteChoice::Never,
                        AutoDeleteChoice::Hours1,
                        AutoDeleteChoice::Hours24,
                        AutoDeleteChoice::Days7,
                        AutoDeleteChoice::Days30,
                    ] {
                        ui.selectable_value(&mut self.auto_delete, choice, choice.label());
                    }
                });
            if let Some(err) = self.form_error.clone() {
                err_text(ui, p, err);
            }
            ui.add_space(8.0);
            if primary_button(ui, p, "Create vault") {
                self.submit_create();
            }
        });
    }

    fn submit_create(&mut self) {
        self.form_error = None;
        if self.username.trim().is_empty() {
            self.form_error = Some("Profile name is required.".to_owned());
            return;
        }
        if self.password.is_empty() {
            self.form_error = Some("Password is required.".to_owned());
            return;
        }
        if self.password != self.confirm_password {
            self.form_error = Some("Passwords do not match.".to_owned());
            return;
        }
        let duress = if self.duress_password.is_empty() {
            None
        } else {
            if self.duress_password != self.confirm_duress_password {
                self.form_error = Some("Duress passwords do not match.".to_owned());
                return;
            }
            if self.duress_password == self.password {
                self.form_error =
                    Some("Duress password must differ from vault password.".to_owned());
                return;
            }
            Some(self.duress_password.clone())
        };
        let expires_at_unix = self
            .auto_delete
            .seconds()
            .map(|s| now_unix() + s)
            .unwrap_or(0);
        self.spawn_vault_action(
            VaultOperation::Creating,
            VaultAction::Create {
                username: self.username.clone(),
                password: self.password.clone(),
                duress_password: duress,
                expires_at_unix,
            },
        );
    }

    fn render_unlock(&mut self, ui: &mut Ui, p: Palette) {
        card(ui, p, |ui| {
            ui.heading("Unlock your vault");
            muted(
                ui,
                p,
                "Enter your vault password. If a duress password is configured, entering it removes local vault data.",
            );
            ui.add_space(10.0);
            ui.label("Password");
            ui.add(
                TextEdit::singleline(&mut self.password)
                    .password(true)
                    .desired_width(320.0),
            );
            if let Some(err) = self.form_error.clone() {
                err_text(ui, p, err);
            }
            ui.add_space(8.0);
            if primary_button(ui, p, "Unlock") {
                if self.password.is_empty() {
                    self.form_error = Some("Password is required.".to_owned());
                } else {
                    self.spawn_vault_action(
                        VaultOperation::Unlocking,
                        VaultAction::Unlock {
                            password: self.password.clone(),
                        },
                    );
                }
            }
        });
    }

    fn render_unlocked(&mut self, ui: &mut Ui, p: Palette) {
        if let Some(err) = self.chat_error.clone() {
            card(ui, p, |ui| {
                err_text(ui, p, format!("Controller: {err}"));
                ui.add_space(4.0);
                if ghost_button(ui, p, "Dismiss") {
                    self.chat_error = None;
                }
            });
            ui.add_space(8.0);
        }
        match self.screen {
            Screen::Chats => self.screen_chats(ui, p),
            Screen::Contacts => self.screen_contacts(ui, p),
            Screen::Groups => self.screen_groups(ui, p),
            Screen::Files => self.screen_files(ui, p),
            Screen::Profile => self.screen_profile(ui, p),
            Screen::Settings => self.screen_settings(ui, p),
        }
    }

    fn screen_chats(&mut self, ui: &mut Ui, p: Palette) {
        card(ui, p, |ui| {
            ui.heading("Chats");
            muted(
                ui,
                p,
                "Connect to a peer by their full address. Messages use the active MLS conversation when available.",
            );
            ui.add_space(8.0);
            ui.label("Peer address or .onion endpoint");
            ui.add(
                TextEdit::singleline(&mut self.peer_address)
                    .desired_width(520.0)
                    .hint_text("/ip4/.../p2p/... or .onion:port"),
            );
            ui.horizontal(|ui| {
                if primary_button(ui, p, "Connect / Dial") {
                    self.dial_peer();
                }
                if ghost_button(ui, p, "Start conversation") {
                    self.start_conversation();
                }
            });
        });
        ui.add_space(10.0);
        card(ui, p, |ui| {
            ui.heading("Message");
            ui.label("Text");
            ui.add(
                TextEdit::multiline(&mut self.message_text)
                    .desired_rows(4)
                    .desired_width(f32::INFINITY),
            );
            ui.horizontal(|ui| {
                if primary_button(ui, p, "Send") {
                    self.send_message();
                }
                if ghost_button(ui, p, "Clear") {
                    self.message_text.clear();
                }
            });
        });
        ui.add_space(10.0);
        card(ui, p, |ui| {
            ui.heading("Recent messages");
            let Some(chat) = self.chat.as_ref() else {
                muted(ui, p, "Chat controller not running.");
                return;
            };
            let messages = chat.active_messages();
            if messages.is_empty() {
                muted(ui, p, "No messages yet.");
            } else {
                for msg in messages.iter().rev().take(30).rev() {
                    let who = if msg.origin == p2p_chat::MessageOrigin::Local {
                        "You"
                    } else {
                        "Peer"
                    };
                    ui.label(RichText::new(format!("{who}: {}", msg.text)).color(p.text));
                    ui.add_space(2.0);
                }
            }
        });
    }

    fn dial_peer(&mut self) {
        let Some(chat) = self.chat.as_mut() else {
            self.chat_error = Some("Chat controller not running.".to_owned());
            return;
        };
        let mode = chat.network_privacy_status().transport_mode;
        match parse_address_for_mode(&self.peer_address, mode) {
            Ok(addr) => {
                if let Err(e) = chat.connect(addr) {
                    self.chat_error = Some(e.to_string());
                }
            }
            Err(e) => self.chat_error = Some(e.to_string()),
        }
    }

    fn start_conversation(&mut self) {
        let Some(chat) = self.chat.as_mut() else {
            self.chat_error = Some("Chat controller not running.".to_owned());
            return;
        };
        let peer = match parse_peer_id(&self.contact_peer_id).or_else(|_| {
            // try extract from address
            self.peer_address
                .rsplit('/')
                .next()
                .ok_or_else(|| p2p_chat::ChatError::InvalidPeerId("missing peer id".to_owned()))
                .and_then(parse_peer_id)
        }) {
            Ok(p) => p,
            Err(e) => {
                self.chat_error = Some(e.to_string());
                return;
            }
        };
        if let Err(e) = chat.start_conversation(peer) {
            self.chat_error = Some(e.to_string());
        }
    }

    fn send_message(&mut self) {
        let Some(chat) = self.chat.as_mut() else {
            self.chat_error = Some("Chat controller not running.".to_owned());
            return;
        };
        let Some(active) = chat.active_info() else {
            self.chat_error =
                Some("No active conversation. Connect and start a conversation first.".to_owned());
            return;
        };
        let Some(channel_id) = active.active_channel else {
            self.chat_error = Some("No active channel is selected.".to_owned());
            return;
        };
        let peer = active.peer;
        let text = self.message_text.trim().to_owned();
        if text.is_empty() {
            return;
        }
        match chat.send_channel_text(peer, channel_id, &text) {
            Ok(_) => {
                self.message_text.clear();
            }
            Err(e) => self.chat_error = Some(e.to_string()),
        }
    }

    fn screen_contacts(&mut self, ui: &mut Ui, p: Palette) {
        card(ui, p, |ui| {
            ui.heading("Contacts & Trust");
            muted(
                ui,
                p,
                "Trust is explicit. Verify contacts out-of-band before treating them as trusted.",
            );
            ui.add_space(8.0);
            ui.label("Peer ID");
            ui.add(
                TextEdit::singleline(&mut self.contact_peer_id)
                    .desired_width(520.0)
                    .hint_text("12D3KooW..."),
            );
            ui.horizontal(|ui| {
                if ghost_button(ui, p, "Copy my Peer ID")
                    && let Some(info) = self.unlocked_info()
                {
                    ui.ctx().copy_text(info.peer_id);
                    self.profile_notice = Some("Your Peer ID copied to clipboard.".to_owned());
                }
                if ghost_button(ui, p, "Use entered ID for chat") {
                    self.profile_notice = Some(
                        "Peer ID kept in contact field. Use Chats > Start conversation.".to_owned(),
                    );
                }
            });
            ui.add_space(8.0);
            ui.label("Import contact URI");
            ui.add(
                TextEdit::singleline(&mut self.contact_uri_input)
                    .desired_width(520.0)
                    .hint_text("p2p-contact://..."),
            );
            if primary_button(ui, p, "Import contact URI") {
                let uri = self.contact_uri_input.trim().to_owned();
                if uri.is_empty() {
                    self.chat_error = Some("Enter a contact URI to import.".to_owned());
                } else if let Some(chat) = self.chat.as_mut() {
                    match chat.import_contact_uri(&uri) {
                        Ok(record) => {
                            self.profile_notice =
                                Some(format!("Imported contact {}", record.peer()));
                            self.contact_uri_input.clear();
                            self.chat_error = None;
                        }
                        Err(e) => self.chat_error = Some(e.to_string()),
                    }
                }
            }
            muted(
                ui,
                p,
                "Verification requires SAS/contact verification flow; trust is not set from this button.",
            );
        });
        ui.add_space(10.0);
        card(ui, p, |ui| {
            ui.heading("Trusted contacts");
            let Some(chat) = self.chat.as_ref() else {
                muted(ui, p, "Chat controller not running.");
                return;
            };
            match chat.trusted_contacts() {
                Ok(contacts) => {
                    if contacts.is_empty() {
                        muted(ui, p, "No trusted contacts yet.");
                    }
                    for c in contacts {
                        let rows =
                            contact_trust_rows(chat.trust_policy(), std::slice::from_ref(&c));
                        for row in rows {
                            ui.label(
                                RichText::new(format!("{}: {}", row.label, row.value))
                                    .color(p.text),
                            );
                        }
                        ui.separator();
                    }
                }
                Err(e) => err_text(ui, p, e.to_string()),
            }
        });
    }

    fn screen_groups(&mut self, ui: &mut Ui, p: Palette) {
        card(ui, p, |ui| {
            ui.heading("Groups / Channels");
            muted(
                ui,
                p,
                "Group and channel support is available through the chat controller. This screen shows active conversation info and basic actions.",
            );
            ui.add_space(8.0);
            ui.label("Channel name");
            ui.add(TextEdit::singleline(&mut self.channel_name).desired_width(260.0));
            if let Some(chat) = self.chat.as_mut()
                && primary_button(ui, p, "Create channel in active group")
            {
                if let Some(active) = chat.active_info() {
                    match chat.create_channel(
                        active.conversation_id,
                        &self.channel_name,
                        Vec::new(),
                    ) {
                        Ok(_) => self.channel_name.clear(),
                        Err(e) => self.chat_error = Some(e.to_string()),
                    }
                } else {
                    self.chat_error = Some("No active conversation.".to_owned());
                }
            }
        });
        ui.add_space(10.0);
        card(ui, p, |ui| {
            ui.heading("Active conversation");
            let Some(chat) = self.chat.as_ref() else {
                muted(ui, p, "Chat controller not running.");
                return;
            };
            let Some(active) = chat.active_info() else {
                muted(ui, p, "No active conversation. Start one in Chats.");
                return;
            };
            ui.label(format!("Peer: {}", active.peer));
            ui.label(format!("Status: {:?}", active.status));
            ui.label(format!("Conversation: {}", hex16(&active.conversation_id)));
            ui.add_space(8.0);
            ui.label(RichText::new("Channels").strong());
            if active.channels.is_empty() {
                muted(ui, p, "No channels.");
            } else {
                for ch in &active.channels {
                    let is_active = active.active_channel == Some(ch.channel_id);
                    let label = if is_active {
                        format!("{} (active)", ch.name)
                    } else {
                        ch.name.clone()
                    };
                    ui.horizontal(|ui| {
                        ui.label(label);
                        if !is_active && ghost_button(ui, p, "Select") {
                            // selection done below via mutable pass
                        }
                    });
                }
                // Mutate selection outside immutable borrow
            }
        });
        // Channel selection actions
        if let Some(chat) = self.chat.as_mut()
            && let Some(active) = chat.active_info()
        {
            let conv = active.conversation_id;
            let active_ch = active.active_channel;
            let channels: Vec<_> = active
                .channels
                .iter()
                .map(|c| (c.channel_id, c.name.clone()))
                .collect();
            // Render a simple selector
            card(ui, p, |ui| {
                ui.label(RichText::new("Select channel").strong());
                for (id, name) in channels {
                    let selected = active_ch == Some(id);
                    let text = if selected {
                        format!("{name} (active)")
                    } else {
                        name
                    };
                    if ui.selectable_label(selected, text).clicked()
                        && !selected
                        && let Err(e) = chat.select_channel(conv, id)
                    {
                        self.chat_error = Some(e.to_string());
                    }
                }
            });
        }
    }

    fn screen_files(&mut self, ui: &mut Ui, p: Palette) {
        card(ui, p, |ui| {
            ui.heading("Files");
            muted(ui, p, file_send_summary());
            ui.add_space(6.0);
            muted(ui, p, file_picker_hint());
            ui.add_space(8.0);
            let active_peer = self
                .chat
                .as_ref()
                .and_then(|c| c.active_info())
                .map(|i| i.peer);
            if let Some(peer) = active_peer {
                ui.label(format!("Active peer: {peer}"));
            } else {
                muted(
                    ui,
                    p,
                    "No active conversation. Start a conversation in Chats first.",
                );
            }
            ui.add_space(6.0);
            let can_send = active_peer.is_some();
            if primary_button(ui, p, "Pick file and send") {
                if !can_send {
                    self.chat_error =
                        Some("No active conversation/peer to send file to.".to_owned());
                } else {
                    self.pick_and_send_file();
                }
            }
            #[cfg(not(feature = "native"))]
            muted(
                ui,
                p,
                "Native file picker is available in native builds (--features native).",
            );
        });
        ui.add_space(10.0);
        card(ui, p, |ui| {
            ui.heading("Transfers");
            let Some(chat) = self.chat.as_ref() else {
                muted(ui, p, "Chat controller not running.");
                return;
            };
            let transfers = chat.file_transfers();
            if transfers.is_empty() {
                muted(ui, p, "No file transfers.");
                return;
            }
            for t in transfers {
                ui.label(format!(
                    "{:?} peer={} bytes={} status={:?}",
                    t.direction, t.peer, t.size, t.status
                ));
                if !t.name.is_empty() {
                    ui.label(
                        RichText::new(format!("name: {}", t.name))
                            .color(p.muted)
                            .small(),
                    );
                }
                ui.separator();
            }
        });
    }

    #[cfg(feature = "native")]
    fn pick_and_send_file(&mut self) {
        let Some(peer) = self
            .chat
            .as_ref()
            .and_then(|c| c.active_info())
            .map(|i| i.peer)
        else {
            self.chat_error = Some("No active conversation/peer to send file to.".to_owned());
            return;
        };
        let Some(path) = FileDialog::new().pick_file() else {
            self.profile_notice = Some("File selection cancelled.".to_owned());
            return;
        };
        let Some(chat) = self.chat.as_mut() else {
            self.chat_error = Some("Chat controller not running.".to_owned());
            return;
        };
        match chat.send_file(peer, &path) {
            Ok(id) => {
                self.profile_notice = Some(format!("File offer sent (transfer {}).", hex16(&id)));
                self.chat_error = None;
            }
            Err(e) => self.chat_error = Some(e.to_string()),
        }
    }

    #[cfg(not(feature = "native"))]
    fn pick_and_send_file(&mut self) {
        self.chat_error =
            Some("File picker requires a native build (--features native).".to_owned());
    }

    fn screen_profile(&mut self, ui: &mut Ui, p: Palette) {
        let Some(info) = self.unlocked_info() else {
            muted(ui, p, "Vault locked.");
            return;
        };
        card(ui, p, |ui| {
            ui.heading("My Profile");
            muted(
                ui,
                p,
                "Share your Profile ID / Peer ID so others can contact you. Keep your vault password private.",
            );
            ui.add_space(8.0);
            ui.label(RichText::new("Profile ID / Peer ID").strong());
            ui.add(TextEdit::singleline(&mut info.peer_id.clone()).desired_width(520.0));
            ui.horizontal(|ui| {
                if primary_button(ui, p, "Copy Peer ID") {
                    ui.ctx().copy_text(info.peer_id.clone());
                    self.profile_notice = Some("Peer ID copied to clipboard.".to_owned());
                }
            });
            ui.add_space(6.0);
            ui.label(format!("Fingerprint: {}", info.fingerprint));
            ui.label(format!("KDF: {}", info.kdf_summary));
        });
        ui.add_space(10.0);
        card(ui, p, |ui| {
            ui.heading("Auto-delete & Duress");
            muted(
                ui,
                p,
                "Auto-delete removes local vault data at next unlock after expiry. Duress password, when entered at unlock, removes local vault data instead of unlocking. Both use best-effort local wipe; not secure erasure on SSD/CoW/journaling/snapshots/backups/VMs.",
            );
            ui.add_space(8.0);
            let (expires, has_duress) = if let Some(session) = self.session.as_ref() {
                (
                    session.expires_at_unix().unwrap_or(0),
                    session.has_duress_password().unwrap_or(false),
                )
            } else {
                (0, false)
            };
            ui.label(format!(
                "Auto-delete expiry: {}",
                if expires == 0 {
                    "disabled".to_owned()
                } else {
                    format!("unix {expires}")
                }
            ));
            ui.label(format!(
                "Duress password configured: {}",
                if has_duress { "yes" } else { "no" }
            ));
            ui.add_space(6.0);
            ui.label("Set auto-delete from now");
            egui::ComboBox::from_id_salt("auto_delete_profile")
                .selected_text(self.auto_delete.label())
                .show_ui(ui, |ui| {
                    for choice in [
                        AutoDeleteChoice::Never,
                        AutoDeleteChoice::Hours1,
                        AutoDeleteChoice::Hours24,
                        AutoDeleteChoice::Days7,
                        AutoDeleteChoice::Days30,
                    ] {
                        ui.selectable_value(&mut self.auto_delete, choice, choice.label());
                    }
                });
            if primary_button(ui, p, "Apply auto-delete")
                && let Some(session) = self.session.as_ref()
            {
                let expires = self
                    .auto_delete
                    .seconds()
                    .map(|s| now_unix() + s)
                    .unwrap_or(0);
                if let Err(e) = session.set_expires_at_unix(expires) {
                    self.chat_error = Some(e.to_string());
                } else {
                    self.profile_notice = Some("Auto-delete setting updated.".to_owned());
                }
            }

            ui.add_space(12.0);
            ui.label(RichText::new("Duress password").strong());
            muted(
                ui,
                p,
                "Requires your current vault password. Duress password must differ from vault password.",
            );
            ui.label("Current vault password");
            ui.add(
                TextEdit::singleline(&mut self.profile_current_password)
                    .password(true)
                    .desired_width(320.0),
            );
            ui.label("New duress password (leave empty to clear)");
            ui.add(
                TextEdit::singleline(&mut self.profile_new_duress)
                    .password(true)
                    .desired_width(320.0),
            );
            ui.label("Confirm new duress password");
            ui.add(
                TextEdit::singleline(&mut self.profile_confirm_duress)
                    .password(true)
                    .desired_width(320.0),
            );
            ui.horizontal(|ui| {
                if primary_button(ui, p, "Set duress password") {
                    let current = self.profile_current_password.clone();
                    let new_duress = self.profile_new_duress.clone();
                    let confirm = self.profile_confirm_duress.clone();
                    if new_duress.is_empty() {
                        self.chat_error = Some(
                            "Enter a new duress password, or use Clear duress password.".to_owned(),
                        );
                    } else if new_duress != confirm {
                        self.chat_error = Some("Duress passwords do not match.".to_owned());
                    } else if let Some(session) = self.session.as_ref() {
                        match session.set_duress_password(&current, &new_duress) {
                            Ok(()) => {
                                self.profile_notice = Some("Duress password updated.".to_owned());
                                self.profile_current_password.zeroize();
                                self.profile_new_duress.zeroize();
                                self.profile_confirm_duress.zeroize();
                            }
                            Err(e) => self.chat_error = Some(e.to_string()),
                        }
                    }
                }
                if ghost_button(ui, p, "Clear duress password") {
                    let current = self.profile_current_password.clone();
                    if let Some(session) = self.session.as_ref() {
                        match session.clear_duress_password(&current) {
                            Ok(()) => {
                                self.profile_notice = Some("Duress password cleared.".to_owned());
                                self.profile_current_password.zeroize();
                                self.profile_new_duress.zeroize();
                                self.profile_confirm_duress.zeroize();
                            }
                            Err(e) => self.chat_error = Some(e.to_string()),
                        }
                    }
                }
            });
        });
        ui.add_space(10.0);
        card(ui, p, |ui| {
            ui.heading("Danger zone");
            muted(
                ui,
                p,
                "Deleting your account removes local vault data, keys, messages, and settings from this device. Best-effort overwrite is used, but SSD/CoW/journaling/snapshots may retain data.",
            );
            ui.add_space(8.0);
            if !self.show_delete_confirm {
                if danger_button(ui, "Delete account and local data") {
                    self.show_delete_confirm = true;
                    self.delete_confirm.clear();
                }
            } else {
                ui.label("Type DELETE to confirm");
                ui.add(TextEdit::singleline(&mut self.delete_confirm).desired_width(220.0));
                ui.horizontal(|ui| {
                    if danger_button(ui, "Permanently delete") {
                        self.delete_account();
                    }
                    if ghost_button(ui, p, "Cancel") {
                        self.show_delete_confirm = false;
                        self.delete_confirm.clear();
                    }
                });
            }
        });
    }

    fn screen_settings(&mut self, ui: &mut Ui, p: Palette) {
        card(ui, p, |ui| {
            ui.heading("Settings");
            muted(
                ui,
                p,
                "Network settings are local configuration. Managed Tor is the default privacy route; changing modes can affect metadata exposure.",
            );
            ui.add_space(8.0);
            ui.label("Transport mode");
            let mode_label = route_status_label(self.network_options.transport_mode);
            egui::ComboBox::from_id_salt("transport_mode")
                .selected_text(mode_label)
                .show_ui(ui, |ui| {
                    for mode in [
                        TransportPrivacyMode::ManagedTor,
                        TransportPrivacyMode::ExternalSocks5,
                        TransportPrivacyMode::Direct,
                    ] {
                        ui.selectable_value(
                            &mut self.network_options.transport_mode,
                            mode,
                            route_status_label(mode),
                        );
                    }
                });
            ui.label("SOCKS5 proxy (ExternalSocks5 only)");
            ui.add(
                TextEdit::singleline(&mut self.network_options.socks5_proxy).desired_width(320.0),
            );
            ui.add_space(8.0);
            ui.label(RichText::new("Details").strong());
            muted(ui, p, network_settings_details());
            ui.add_space(8.0);
            if primary_button(ui, p, "Apply network settings") {
                self.apply_network_settings();
            }
        });
        ui.add_space(10.0);
        card(ui, p, |ui| {
            ui.heading("Status");
            let state = self.state.clone();
            let info = self.network_info();
            let banner = runtime_banner(&self.info, &state, info.as_ref());
            ui.label(banner);
            if let Some(info) = info {
                ui.label(format!("Transport: {:?}", info.privacy.transport_mode));
            }
            let security = security_rows_with_scanner(
                &state,
                self.network_info().as_ref(),
                self.chat.as_ref().and_then(|c| c.active_info()).as_ref(),
                self.chat.as_ref().map(|c| c.security_config()),
            );
            for row in security {
                ui.label(format!("{}: {}", row.label, row.value));
            }
        });
    }

    fn apply_network_settings(&mut self) {
        let Some(session) = self.session.as_ref() else {
            self.chat_error = Some("Vault is locked.".to_owned());
            return;
        };
        let identity = session.identity().clone();
        let config = match self.network_options.to_config() {
            Ok(c) => c,
            Err(e) => {
                self.chat_error = Some(e.to_string());
                return;
            }
        };
        let controller = match MessengerController::start_with_control_log(
            &identity,
            config,
            match session.try_clone() {
                Ok(s) => s,
                Err(e) => {
                    self.chat_error = Some(e.to_string());
                    return;
                }
            },
        ) {
            Ok(c) => c,
            Err(e) => {
                self.chat_error = Some(e.to_string());
                return;
            }
        };
        self.chat = Some(controller);
        self.profile_notice = Some(
            "Network settings applied. Controller restarted with new configuration.".to_owned(),
        );
    }
}

fn short(value: &str, max_chars: usize) -> String {
    if value.chars().count() <= max_chars {
        return value.to_owned();
    }
    let mut out: String = value.chars().take(max_chars.saturating_sub(1)).collect();
    out.push('…');
    out
}

fn hex16(bytes: &[u8; 16]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn vault_directory() -> PathBuf {
    dirs::data_local_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join("p2p-messenger")
}

#[cfg(feature = "native")]
impl eframe::App for MessengerApp {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        self.render(ui);
    }
}
