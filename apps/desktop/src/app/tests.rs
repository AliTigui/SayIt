use super::*;

fn app() -> (tempfile::TempDir, MessengerApp) {
    let directory = tempfile::tempdir().expect("temp directory");
    let vault = Vault::open(directory.path()).expect("vault");
    (
        directory,
        MessengerApp::with_vault(p2p_core::app_info(), vault),
    )
}

#[test]
fn switching_conversations_and_channels_keeps_drafts_bound_to_the_recipient() {
    let (_directory, mut app) = app();
    let first = Some(([1; 16], [2; 16]));
    let second = Some(([3; 16], [2; 16]));
    let channel = Some(([1; 16], [4; 16]));
    app.switch_composer(first);
    app.message_text = "only for first".to_owned();
    app.switch_composer(second);
    assert!(app.message_text.is_empty());
    app.message_text = "only for second".to_owned();
    app.switch_composer(channel);
    assert!(app.message_text.is_empty());
    app.switch_composer(first);
    assert_eq!(app.message_text, "only for first");
    app.switch_composer(second);
    assert_eq!(app.message_text, "only for second");
}

#[test]
fn locking_clears_drafts_passwords_contact_data_and_private_notices() {
    let (_directory, mut app) = app();
    app.switch_composer(Some(([1; 16], [2; 16])));
    app.message_text = "private draft".to_owned();
    app.switch_composer(Some(([3; 16], [4; 16])));
    app.password = "private password".to_owned();
    app.profile_current_password = "private current password".to_owned();
    app.verification_offer = "private contact exchange".to_owned();
    app.chat_error = Some("private peer identifier".to_owned());
    app.profile_notice = Some("private verification code".to_owned());
    app.lock();
    assert!(app.message_text.is_empty());
    assert!(app.drafts.is_empty());
    assert!(app.password.is_empty());
    assert!(app.profile_current_password.is_empty());
    assert!(app.verification_offer.is_empty());
    assert!(app.chat_error.is_none());
    assert!(app.profile_notice.is_none());
    assert!(app.composer_context.is_none());
}

#[test]
fn onboarding_and_locked_views_render_at_small_and_large_window_sizes() {
    let (_directory, mut app) = app();
    let ctx = Context::default();
    for size in [vec2(600.0, 500.0), vec2(1280.0, 800.0)] {
        for state in [VaultState::Missing, VaultState::Locked] {
            app.state = state;
            let output = ctx.run_ui(
                egui::RawInput {
                    screen_rect: Some(egui::Rect::from_min_size(egui::Pos2::ZERO, size)),
                    ..Default::default()
                },
                |ui| app.render(ui),
            );
            assert!(!output.shapes.is_empty());
        }
    }
}

#[test]
fn unlocked_screens_render_and_idle_lock_drops_the_real_session() {
    let (_directory, mut app) = app();
    let identity = Identity::generate().expect("identity");
    let session = app
        .vault
        .create("GUI test", "gui-test-password", &identity)
        .expect("session");
    let config = p2p_network::NetworkConfig {
        listen_addr: "/ip4/127.0.0.1/tcp/0".parse().expect("loopback"),
        ..p2p_network::NetworkConfig::direct()
    };
    let chat = MessengerController::start_with_control_log(
        &identity,
        config,
        session.try_clone().expect("clone session"),
    )
    .expect("controller");
    app.session = Some(session);
    app.chat = Some(chat);
    app.state = VaultState::Unlocked(app.unlocked_info().expect("unlocked info"));
    let ctx = Context::default();
    for screen in [
        Screen::Chats,
        Screen::Contacts,
        Screen::Groups,
        Screen::Files,
        Screen::Profile,
        Screen::Settings,
    ] {
        app.screen = screen;
        let output = ctx.run_ui(egui::RawInput::default(), |ui| app.render(ui));
        assert!(!output.shapes.is_empty());
    }
    app.last_activity = std::time::Instant::now() - std::time::Duration::from_secs(301);
    let _ = ctx.run_ui(egui::RawInput::default(), |ui| app.render(ui));
    assert!(app.session.is_none());
    assert!(app.chat.is_none());
    assert_eq!(app.state, VaultState::Locked);
}
