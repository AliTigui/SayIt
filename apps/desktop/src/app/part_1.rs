// egui desktop shell. Pure Rust UI; no webview/DOM/Node.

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

use zeroize::{Zeroize, Zeroizing};

use crate::model::{
    NetworkInfo, NetworkOptions, Theme, UnlockedInfo, VaultOperation, VaultState, file_picker_hint,
    file_send_summary, network_settings_details, next_theme, runtime_banner,
    security_rows_with_scanner,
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
        password: Zeroizing<String>,
        duress_password: Option<Zeroizing<String>>,
        expires_at_unix: i64,
    },
    Unlock {
        password: Zeroizing<String>,
    },
}

struct VaultOutcome {
    operation: VaultOperation,
    result: Result<Session, StorageError>,
}

type ScanCompletion = (u64, p2p_chat::PeerId, p2p_chat::FileScanResult);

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
    fn all() -> [Screen; 4] {
        [Self::Chats, Self::Contacts, Self::Profile, Self::Settings]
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
    chat_search: String,
    verification_offer: String,
    verification_response: String,
    verification_reply: String,
    verification_sas: String,
    verification_expected_sas: Option<String>,
    composer_context: Option<([u8; 16], [u8; 16])>,
    drafts: std::collections::HashMap<([u8; 16], [u8; 16]), Zeroizing<String>>,
    last_activity: std::time::Instant,
    scan_sender: mpsc::Sender<ScanCompletion>,
    scan_receiver: mpsc::Receiver<ScanCompletion>,
    scans_pending: std::collections::HashSet<p2p_chat::PeerId>,
    session_generation: u64,
    local_scanner_enabled: bool,
    #[cfg(feature = "native")]
    pending_save: Option<([u8; 16], p2p_chat::ReleasedFile)>,
}

impl MessengerApp {
    pub fn new(info: AppInfo) -> Result<Self, StorageError> {
        let vault = Vault::open(vault_directory())?;
        Ok(Self::with_vault(info, vault))
    }

    fn with_vault(info: AppInfo, vault: Vault) -> Self {
        let state = if vault.exists() {
            VaultState::Locked
        } else {
            VaultState::Missing
        };
        let (sender, receiver) = mpsc::channel();
        let (scan_sender, scan_receiver) = mpsc::channel();
        Self {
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
            chat_search: String::new(),
            verification_offer: String::new(),
            verification_response: String::new(),
            verification_reply: String::new(),
            verification_sas: String::new(),
            verification_expected_sas: None,
            composer_context: None,
            drafts: std::collections::HashMap::new(),
            last_activity: std::time::Instant::now(),
            scan_sender,
            scan_receiver,
            scans_pending: std::collections::HashSet::new(),
            session_generation: 0,
            local_scanner_enabled: false,
            #[cfg(feature = "native")]
            pending_save: None,
        }
    }

    pub fn session(&self) -> Option<&Session> {
        self.session.as_ref()
    }

    pub fn vault_state(&self) -> &VaultState {
        &self.state
    }
}
