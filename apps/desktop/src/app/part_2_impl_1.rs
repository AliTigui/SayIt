impl MessengerApp {
    fn poll_worker(&mut self) {
        while let Ok(outcome) = self.receiver.try_recv() {
            self.password.zeroize();
            self.confirm_password.zeroize();
            self.duress_password.zeroize();
            self.confirm_duress_password.zeroize();
            match outcome.result {
                Ok(session) => {
                    // Read settings only from the authenticated vault. Invalid
                    // routing settings must never silently enable direct networking.
                    let settings = session
                        .get_setting("desktop.network")
                        .map_err(|error| error.to_string())
                        .and_then(|saved| {
                            saved
                                .map(|value| NetworkOptions::from_saved_value(&value))
                                .transpose()
                        });
                    let name = session.display_name();
                    match (settings, name) {
                        (Ok(options), Ok(name)) => {
                            self.network_options = options.unwrap_or_default();
                            self.username = name;
                        }
                        (Err(error), _) => {
                            self.state = VaultState::Failed {
                                operation: outcome.operation,
                                message: error,
                            };
                            continue;
                        }
                        (_, Err(error)) => {
                            self.state = VaultState::Failed {
                                operation: outcome.operation,
                                message: error.to_string(),
                            };
                            continue;
                        }
                    }
                    self.local_scanner_enabled = match session.get_setting("desktop.local-scanner")
                    {
                        Ok(value) => value.as_deref() == Some("enabled"),
                        Err(error) => {
                            self.state = VaultState::Failed {
                                operation: outcome.operation,
                                message: error.to_string(),
                            };
                            continue;
                        }
                    };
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
                        self.last_activity = std::time::Instant::now();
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
            self.duress_password.zeroize();
            self.confirm_duress_password.zeroize();
        }
    }

    fn poll_chat(&mut self) {
        while let Ok((generation, peer, result)) = self.scan_receiver.try_recv() {
            if generation != self.session_generation {
                continue;
            }
            self.scans_pending.remove(&peer);
            if let Some(chat) = self.chat.as_mut()
                && let Err(error) = chat.apply_file_scan(result)
            {
                self.chat_error = Some(error.to_string());
            }
        }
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
        let mut controller = MessengerController::start_with_vault_and_file_policy(
            &identity,
            config,
            session.try_clone().map_err(|e| e.to_string())?,
            p2p_chat::FileConfig::default(),
            desktop_file_policy(self.local_scanner_enabled),
            p2p_chat::DEFAULT_FILE_TRANSFER_TIMEOUT,
        )
        .map_err(|e| e.to_string())?;
        controller.set_trust_policy(p2p_chat::ContactTrustPolicy::RequireVerified);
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
                            duress_password.as_ref().map(|password| password.as_str()),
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
        self.session_generation = self.session_generation.wrapping_add(1);
        self.scans_pending.clear();
        #[cfg(feature = "native")]
        {
            self.pending_save = None;
        }
        self.chat = None;
        self.session = None;
        self.state = if self.vault.exists() {
            VaultState::Locked
        } else {
            VaultState::Missing
        };
        self.message_text.zeroize();
        self.drafts.clear();
        self.composer_context = None;
        self.peer_address.zeroize();
        self.contact_peer_id.zeroize();
        self.contact_uri_input.zeroize();
        self.channel_name.zeroize();
        self.username.zeroize();
        self.chat_search.zeroize();
        self.verification_offer.zeroize();
        self.verification_response.zeroize();
        self.verification_reply.zeroize();
        self.verification_sas.zeroize();
        self.verification_expected_sas = None;
        self.chat_error = None;
        self.form_error = None;
        self.profile_notice = None;
        self.screen = Screen::Chats;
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
        // Stop the controller and release its vault connection before deleting.
        self.chat = None;
        let result = if let Some(session) = self.session.take() {
            session.destroy()
        } else {
            self.vault.wipe()
        };
        self.lock();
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
                    if let Some(chat) = self.chat.as_ref() {
                        let route = chat.network_privacy_status().transport_mode;
                        muted(
                            ui,
                            p,
                            match route {
                                TransportPrivacyMode::ManagedTor => "Tor",
                                TransportPrivacyMode::Direct => "Direct · IP visible",
                                _ => "External proxy",
                            },
                        );
                    }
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
                    });
                });
            });
    }

    fn render_nav(&mut self, ui: &mut Ui, p: Palette) {
        if self.session.is_none() {
            return;
        }
        Panel::top("nav")
            .frame(
                Frame::new()
                    .fill(p.panel)
                    .stroke(Stroke::new(1.0, p.line))
                    .inner_margin(Margin::same(12)),
            )
            .show(ui, |ui| {
                ui.horizontal_wrapped(|ui| {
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
                        if ui.add(btn).clicked() {
                            self.screen = screen;
                        }
                    }
                });
            });
    }

    pub fn render(&mut self, ui: &mut Ui) {
        // Network and Argon2 workers do not generate OS input events.
        ui.ctx()
            .request_repaint_after(std::time::Duration::from_millis(100));
        if self.session.is_some() {
            if self.last_activity.elapsed() >= std::time::Duration::from_secs(5 * 60) {
                self.lock();
            } else if ui.input(|input| !input.events.is_empty()) {
                self.last_activity = std::time::Instant::now();
            }
        }
        let p = palette(self.theme);
        apply_style(ui.ctx(), p);
        self.poll_worker();
        self.poll_chat();
        self.render_top(ui, p);
        self.render_nav(ui, p);
        CentralPanel::default()
            .frame(Frame::new().fill(p.bg).inner_margin(Margin::same(20)))
            .show(ui, |ui| {
                if self.session.is_some() && self.screen == Screen::Chats {
                    self.render_body(ui, p);
                } else {
                    ScrollArea::vertical().show(ui, |ui| self.render_body(ui, p));
                }
            });
    }

    fn render_body(&mut self, ui: &mut Ui, p: Palette) {
        if let Some(note) = self.profile_notice.clone() {
            card(ui, p, |ui| {
                ui.label(RichText::new(note).color(p.warn));
                if ui.small_button("Dismiss").clicked() {
                    self.profile_notice = None;
                }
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
                        "Protecting your local messages. This may take a moment.",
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
            ui.heading("Welcome to P2P Messenger");
            muted(
                ui,
                p,
                "Choose a name and password to protect your chats on this device. No phone number or email needed. Keep your password safe: there is no password reset.",
            );
            ui.add_space(10.0);
            ui.label("Profile name");
            ui.add(
                TextEdit::singleline(&mut self.username)
                    .char_limit(64)
                    .desired_width(320.0),
            );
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
            ui.collapsing("Advanced: automatic deletion and duress password", |ui| {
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
            });
            if let Some(err) = self.form_error.clone() {
                err_text(ui, p, err);
            }
            ui.add_space(8.0);
            if primary_button(ui, p, "Get started") {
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
            Some(Zeroizing::new(std::mem::take(&mut self.duress_password)))
        };
        let expires_at_unix = self
            .auto_delete
            .seconds()
            .map(|s| now_unix() + s)
            .unwrap_or(0);
        let password = Zeroizing::new(std::mem::take(&mut self.password));
        self.spawn_vault_action(
            VaultOperation::Creating,
            VaultAction::Create {
                username: self.username.clone(),
                password,
                duress_password: duress,
                expires_at_unix,
            },
        );
        self.confirm_password.zeroize();
        self.confirm_duress_password.zeroize();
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
                    let password = Zeroizing::new(std::mem::take(&mut self.password));
                    self.spawn_vault_action(
                        VaultOperation::Unlocking,
                        VaultAction::Unlock { password },
                    );
                }
            }
        });
    }

    fn render_unlocked(&mut self, ui: &mut Ui, p: Palette) {
        if let Some(err) = self.chat_error.clone() {
            card(ui, p, |ui| {
                err_text(ui, p, err);
                ui.add_space(4.0);
                if ghost_button(ui, p, "Dismiss") {
                    self.chat_error = None;
                    if let Some(chat) = self.chat.as_mut() {
                        chat.clear_error();
                    }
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
        ui.horizontal(|ui| {
            ui.heading("Chats");
            if primary_button(ui, p, "New chat") {
                self.screen = Screen::Contacts;
            }
        });
        let Some(chat) = self.chat.as_ref() else {
            muted(ui, p, "Chat is starting…");
            return;
        };
        let conversations = chat.conversation_infos();
        let active = chat.active_info();
        let contacts = match chat.trusted_contacts() {
            Ok(contacts) => contacts,
            Err(error) => {
                err_text(ui, p, error.to_string());
                return;
            }
        };
        let name = |peer| crate::model::contact_name(&contacts, peer);
        if conversations.is_empty() {
            ui.add_space(40.0);
            ui.heading("Your conversations start here");
            muted(
                ui,
                p,
                "Add a contact, compare your verification codes, then start chatting.",
            );
            return;
        }
        ui.add(TextEdit::singleline(&mut self.chat_search).hint_text("Search chats"));
        ScrollArea::vertical()
            .id_salt("chat_list")
            .max_height(120.0)
            .show(ui, |ui| {
                for conversation in &conversations {
                    let title = name(conversation.peer);
                    if !title
                        .to_lowercase()
                        .contains(&self.chat_search.to_lowercase())
                    {
                        continue;
                    }
                    if ui
                        .selectable_label(
                            active
                                .as_ref()
                                .is_some_and(|a| a.conversation_id == conversation.conversation_id),
                            title,
                        )
                        .clicked()
                        && let Some(chat) = self.chat.as_mut()
                        && let Err(error) = chat.select_conversation(conversation.conversation_id)
                    {
                        self.chat_error = Some(error.to_string());
                    }
                }
            });
        let active = self.chat.as_ref().and_then(|chat| chat.active_info());
        let Some(active) = active else { return };
        let context = active
            .active_channel
            .map(|channel| (active.conversation_id, channel));
        self.switch_composer(context);
        ui.separator();
        ui.horizontal(|ui| {
            ui.label(RichText::new(name(active.peer)).strong().size(20.0));
            if ui.small_button("Chat details").clicked() {
                self.screen = Screen::Groups;
            }
            if ui.small_button("Files").clicked() {
                self.screen = Screen::Files;
            }
        });
        let blocked = crate::model::composer_block_reason(&active);
        muted(
            ui,
            p,
            blocked
                .unwrap_or("End-to-end encrypted • delivery requires the other device to connect"),
        );
        muted(
            ui,
            p,
            "Message text is session-only and disappears when you lock or close the app.",
        );
        let messages = self
            .chat
            .as_ref()
            .map(|chat| chat.active_messages())
            .unwrap_or_default();
        let height = (ui.available_height() - 115.0).max(100.0);
        ScrollArea::vertical()
            .id_salt(("history", context))
            .stick_to_bottom(true)
            .max_height(height)
            .min_scrolled_height(height)
            .auto_shrink([false, false])
            .show(ui, |ui| {
                if messages.is_empty() {
                    muted(ui, p, "Say hello. Messages appear here.");
                } else {
                    for msg in &messages {
                        let local = msg.origin == p2p_chat::MessageOrigin::Local;
                        ui.with_layout(
                            if local {
                                Layout::right_to_left(Align::TOP)
                            } else {
                                Layout::left_to_right(Align::TOP)
                            },
                            |ui| {
                                Frame::new()
                                    .fill(if local { p.primary_soft } else { p.card })
                                    .corner_radius(12.0)
                                    .inner_margin(12)
                                    .show(ui, |ui| {
                                        ui.set_max_width((ui.available_width() * 0.8).max(100.0));
                                        ui.vertical(|ui| {
                                            if !local {
                                                muted(ui, p, name(msg.peer));
                                            }
                                            ui.label(&msg.text);
                                            if let Some(delivery) = msg.delivery {
                                                muted(
                                                    ui,
                                                    p,
                                                    crate::model::delivery_label(delivery),
                                                );
                                            }
                                        });
                                    });
                            },
                        );
                        ui.add_space(6.0);
                    }
                }
            });
        ui.separator();
        let can_send = blocked.is_none() && !self.message_text.trim().is_empty();
        let mut send = false;
        ui.add_enabled_ui(blocked.is_none(), |ui| {
            // Consume Enter before TextEdit inserts a newline; Shift+Enter is multiline.
            let editor_id = ui.make_persistent_id("message_composer");
            if ui.memory(|memory| memory.has_focus(editor_id)) {
                send = ui
                    .input_mut(|input| input.consume_key(egui::Modifiers::NONE, egui::Key::Enter));
            }
            ui.add(
                TextEdit::multiline(&mut self.message_text)
                    .id(editor_id)
                    .hint_text("Type a message…")
                    .desired_rows(2)
                    .char_limit(p2p_chat::MAX_CHANNEL_TEXT_BYTES)
                    .desired_width(f32::INFINITY),
            );
            ui.horizontal(|ui| {
                if ui
                    .add_enabled(cfg!(feature = "native"), Button::new("Attach file"))
                    .clicked()
                {
                    self.pick_and_send_file();
                }
                send |= ui
                    .add_enabled(can_send, Button::new("Send").fill(p.primary_soft))
                    .clicked();
                muted(ui, p, "Enter to send · Shift+Enter for a new line");
            });
        });
        if send && can_send {
            self.send_message();
        }
    }

    fn switch_composer(&mut self, context: Option<([u8; 16], [u8; 16])>) {
        if self.composer_context == context {
            return;
        }
        if let Some(previous) = self.composer_context {
            self.drafts.insert(
                previous,
                Zeroizing::new(std::mem::take(&mut self.message_text)),
            );
        } else {
            self.message_text.zeroize();
        }
        self.message_text = context
            .and_then(|key| self.drafts.remove(&key))
            .map(|draft| draft.to_string())
            .unwrap_or_default();
        self.composer_context = context;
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
        let existing = chat
            .conversation_infos()
            .into_iter()
            .find(|info| info.members.len() == 2 && info.members.contains(&peer));
        let result = match existing {
            Some(info) => chat.select_conversation(info.conversation_id),
            None => chat.start_conversation(peer).map(|_| ()),
        };
        match result {
            Ok(()) => self.screen = Screen::Chats,
            Err(e) => self.chat_error = Some(e.to_string()),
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
                self.message_text.zeroize();
            }
            Err(e) => self.chat_error = Some(e.to_string()),
        }
    }

    fn screen_contacts(&mut self, ui: &mut Ui, p: Palette) {
        self.render_contact_book(ui, p);
    }

    fn screen_groups(&mut self, ui: &mut Ui, p: Palette) {
        card(ui, p, |ui| {
            ui.heading("Chat details");
            if ghost_button(ui, p, "Back to chat") {
                self.screen = Screen::Chats;
            }
            muted(
                ui,
                p,
                "Channels organize messages within this conversation.",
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
            ui.label(active.status.description());
            ui.label(format!("{} members", active.members.len()));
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
                ui.collapsing("Group members", |ui| {
                    let local = chat.identity().peer_id();
                    let is_admin = active.admin == local;
                    let contacts = match chat.trusted_contacts() {
                        Ok(contacts) => contacts,
                        Err(error) => {
                            err_text(ui, p, error.to_string());
                            return;
                        }
                    };
                    for peer in &active.members {
                        ui.horizontal(|ui| {
                            ui.label(if *peer == local {
                                "You".to_owned()
                            } else {
                                crate::model::contact_name(&contacts, *peer)
                            });
                            if is_admin
                                && *peer != local
                                && ui.small_button("Remove").clicked()
                                && let Err(error) = chat.remove_member(conv, *peer)
                            {
                                self.chat_error = Some(error.to_string());
                            }
                        });
                    }
                    if is_admin {
                        for contact in contacts.iter().filter(|contact| {
                            contact.state() == p2p_chat::ContactTrustState::Verified
                                && !active.members.contains(&contact.peer())
                        }) {
                            if ui
                                .button(format!(
                                    "Add {}",
                                    crate::model::contact_name(&contacts, contact.peer())
                                ))
                                .clicked()
                                && let Err(error) = chat.add_member(conv, contact.peer())
                            {
                                self.chat_error = Some(error.to_string());
                            }
                        }
                        if active.pending_operation.is_some()
                            && ui.button("Retry pending update").clicked()
                            && let Err(error) = chat.retry_pending_group_operation(conv)
                        {
                            self.chat_error = Some(error.to_string());
                        }
                    }
                });
            });
        }
    }

    fn screen_files(&mut self, ui: &mut Ui, p: Palette) {
        #[cfg(feature = "native")]
        if self.pending_save.is_some() {
            muted(
                ui,
                p,
                "A file could not be saved. Retry below with a new filename, or discard the in-memory copy.",
            );
            if ui.button("Discard unsaved copy").clicked() {
                self.pending_save = None;
            }
        }
        card(ui, p, |ui| {
            ui.heading("Files");
            if ghost_button(ui, p, "Back to chat") {
                self.screen = Screen::Chats;
            }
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
            if ui
                .add_enabled(
                    can_send && cfg!(feature = "native"),
                    Button::new("Choose file"),
                )
                .clicked()
            {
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
            let Some(chat) = self.chat.as_mut() else {
                muted(ui, p, "Chat controller not running.");
                return;
            };
            let transfers = chat.file_transfers();
            if transfers.is_empty() {
                muted(ui, p, "No file transfers.");
                return;
            }
            for t in transfers {
                ui.label(format!("{} · {} bytes", t.name, t.size));
                ui.label(t.status.description());
                let progress = if t.chunks_total == 0 {
                    0.0
                } else {
                    t.chunks_done as f32 / t.chunks_total as f32
                };
                ui.add(egui::ProgressBar::new(progress).show_percentage());
                if t.status.active()
                    && ui.button("Cancel transfer").clicked()
                    && let Err(error) = chat.abort_file(t.peer)
                {
                    self.chat_error = Some(error.to_string());
                }
                if t.direction == p2p_chat::TransferDirection::Incoming && t.status.completed() {
                    muted(ui, p, t.scan.description());
                    if !self.local_scanner_enabled {
                        muted(
                            ui,
                            p,
                            "Enable local ClamAV scanning in Settings to save TXT, PNG and GIF files.",
                        );
                    }
                    if ui
                        .add_enabled(
                            self.local_scanner_enabled && !self.scans_pending.contains(&t.peer),
                            Button::new("Scan file"),
                        )
                        .clicked()
                    {
                        match chat.file_scan_task(t.peer) {
                            Ok(task) => {
                                self.scans_pending.insert(t.peer);
                                let tx = self.scan_sender.clone();
                                let generation = self.session_generation;
                                thread::spawn(move || {
                                    let _ = tx.send((generation, t.peer, task()));
                                });
                            }
                            Err(error) => self.chat_error = Some(error.to_string()),
                        }
                    }
                    if self.scans_pending.contains(&t.peer) {
                        ui.spinner();
                    }
                    #[cfg(feature = "native")]
                    if t.scan.permits_release()
                        && (!t.released
                            || self
                                .pending_save
                                .as_ref()
                                .is_some_and(|(id, _)| *id == t.transfer_id))
                        && self
                            .pending_save
                            .as_ref()
                            .is_none_or(|(id, _)| *id == t.transfer_id)
                        && ui.button("Save file…").clicked()
                        && let Some(path) = FileDialog::new().set_file_name(&t.name).save_file()
                    {
                        if self.pending_save.is_none() {
                            match chat.approve_and_release_file(t.peer) {
                                Ok(file) => self.pending_save = Some((t.transfer_id, file)),
                                Err(error) => self.chat_error = Some(error.to_string()),
                            }
                        }
                        if let Some((_, file)) = self.pending_save.as_ref() {
                            match save_released_file(&path, file) {
                                Ok(()) => {
                                    self.pending_save = None;
                                    self.profile_notice =
                                        Some("File saved outside the encrypted vault.".to_owned());
                                }
                                Err(error) => self.chat_error = Some(error),
                            }
                        }
                    }
                    if ui.button("Cancel file release").clicked()
                        && let Err(error) = chat.cancel_file(t.peer)
                    {
                        self.chat_error = Some(error.to_string());
                    }
                }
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
}
