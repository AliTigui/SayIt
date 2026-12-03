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
                "Auto-delete removes local vault data after successful password authentication at next unlock after expiry. Duress password, when entered at unlock, removes local vault data instead of unlocking. Both use best-effort local wipe; not secure erasure on SSD/CoW/journaling/snapshots/backups/VMs.",
            );
            ui.add_space(8.0);
            if let Some(session) = self.session.as_ref() {
                match session.expiry_requires_confirmation() {
                    Ok(true) => { ui.label("Legacy auto-delete was not authenticated. Confirm a new setting below; no deletion is scheduled until confirmed."); }
                    Err(_) => { ui.label("Expiry policy authentication failed."); }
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
