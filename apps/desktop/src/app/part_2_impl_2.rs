impl MessengerApp {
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
                "Share your contact link and connection address with a friend. Keep your password private.",
            );
            ui.add_space(8.0);
            ui.horizontal(|ui| {
                if primary_button(ui, p, "Copy contact link") {
                    self.copy_contact_link(ui);
                }
            });
            ui.collapsing("Identity details", |ui| {
                ui.label(format!("Peer ID: {}", info.peer_id));
                if ghost_button(ui, p, "Copy Peer ID") {
                    ui.ctx().copy_text(info.peer_id.clone());
                    self.profile_notice = Some("Peer ID copied to clipboard.".to_owned());
                }
                ui.label(format!("Fingerprint: {}", info.fingerprint));
                ui.label(format!("KDF: {}", info.kdf_summary));
            });
            if let Some(chat) = self.chat.as_ref() {
                let addresses = chat.listen_addresses();
                if addresses.is_empty() {
                    muted(
                        ui,
                        p,
                        "Connection address is not ready yet. Tor may take a few minutes.",
                    );
                }
                for address in addresses {
                    let address = address.to_string();
                    // Listener announcements may omit the expected peer identity.
                    let address = if address.contains("/p2p/") {
                        address
                    } else {
                        format!("{address}/p2p/{}", info.peer_id)
                    };
                    if ui
                        .button("Copy connection address")
                        .on_hover_text(&address)
                        .clicked()
                    {
                        ui.ctx().copy_text(address);
                        self.profile_notice = Some("Connection address copied.".to_owned());
                    }
                }
            }
        });
        ui.add_space(10.0);
        card(ui, p, |ui| {
            ui.heading("Auto-delete & Duress");
            muted(
                ui,
                p,
                "Auto-delete removes local vault data after successful password authentication at next unlock after expiry. Duress password, when entered at unlock, removes local vault data instead of unlocking. Both use best-effort local wipe; not secure erasure on SSD/CoW/journaling/snapshots/backups/VMs.",
            );
            ui.add_space(8.0);
            if let Some(session) = self.session.as_ref() {
                match session.expiry_requires_confirmation() {
                    Ok(true) => {
                        ui.label("Legacy auto-delete was not authenticated. Confirm a new setting below; no deletion is scheduled until confirmed.");
                    }
                    Err(_) => {
                        ui.label("Expiry policy authentication failed.");
                    }
                    Ok(false) => {}
                }
            }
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
                    let current = Zeroizing::new(self.profile_current_password.clone());
                    let new_duress = Zeroizing::new(self.profile_new_duress.clone());
                    let confirm = Zeroizing::new(self.profile_confirm_duress.clone());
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
                    let current = Zeroizing::new(self.profile_current_password.clone());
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
                "Your chats lock automatically after 5 minutes without activity.",
            );
            ui.checkbox(
                &mut self.local_scanner_enabled,
                "Use local ClamAV to scan received files",
            );
            muted(
                ui,
                p,
                "Requires clamd on 127.0.0.1:3310. File contents are sent only to that local service; configure it not to retain samples. Saving is limited to validated TXT, PNG and GIF files after a clean scan.",
            );
            muted(
                ui,
                p,
                "Network settings are local configuration. Managed Tor is the default privacy route; changing modes can affect metadata exposure.",
            );
            ui.add_space(8.0);
            ui.label("Transport mode");
            let mode_label = route_choice_label(self.network_options.transport_mode);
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
                            route_choice_label(mode),
                        );
                    }
                });
            muted(ui, p, self.network_options.route_semantics());
            if self.network_options.transport_mode.uses_external_socks5() {
                ui.label("Proxy address (IP:port)");
                ui.add(
                    TextEdit::singleline(&mut self.network_options.socks5_proxy)
                        .desired_width(320.0),
                );
            } else {
                self.network_options.socks5_proxy.clear();
            }
            ui.add_space(8.0);
            ui.collapsing("Advanced network details", |ui| {
                muted(ui, p, network_settings_details());
            });
            ui.add_space(8.0);
            muted(
                ui,
                p,
                "Applying settings restarts connections and clears session-only messages.",
            );
            if primary_button(ui, p, "Apply settings") {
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
        if !self.scans_pending.is_empty()
            || self.chat.as_ref().is_some_and(|chat| {
                chat.file_transfers()
                    .iter()
                    .any(|file| file.status.active())
            })
        {
            self.chat_error = Some(
                "Finish or cancel active transfers and wait for scans before applying settings."
                    .to_owned(),
            );
            return;
        }
        #[cfg(feature = "native")]
        if self.pending_save.is_some() {
            self.chat_error =
                Some("Save or discard the unsaved file before applying settings.".to_owned());
            return;
        }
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
        let saved = match self.network_options.saved_value() {
            Ok(saved) => saved,
            Err(error) => {
                self.chat_error = Some(error);
                return;
            }
        };
        if let Err(error) = session.set_setting("desktop.network", &saved) {
            self.chat_error = Some(error.to_string());
            return;
        }
        if let Err(error) = session.set_setting(
            "desktop.local-scanner",
            if self.local_scanner_enabled {
                "enabled"
            } else {
                "disabled"
            },
        ) {
            self.chat_error = Some(error.to_string());
            return;
        }
        // Stop the old worker first so a privacy-mode change cannot leave two
        // transports running against the same identity and MLS provider.
        self.chat = None;
        self.session_generation = self.session_generation.wrapping_add(1);
        let mut controller = match MessengerController::start_with_vault_and_file_policy(
            &identity,
            config,
            match session.try_clone() {
                Ok(s) => s,
                Err(e) => {
                    self.chat_error = Some(e.to_string());
                    return;
                }
            },
            p2p_chat::FileConfig::default(),
            desktop_file_policy(self.local_scanner_enabled),
            p2p_chat::DEFAULT_FILE_TRANSFER_TIMEOUT,
        ) {
            Ok(c) => c,
            Err(e) => {
                self.chat_error = Some(e.to_string());
                return;
            }
        };
        controller.set_trust_policy(p2p_chat::ContactTrustPolicy::RequireVerified);
        self.chat = Some(controller);
        self.profile_notice = Some("Settings saved. Reconnect to continue chatting.".to_owned());
    }
}
