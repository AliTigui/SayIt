impl MessengerApp {
    fn render_contact_book(&mut self, ui: &mut Ui, p: Palette) {
        ui.heading("Contacts");
        card(ui, p, |ui| {
            ui.label(RichText::new("Add a friend").strong());
            muted(
                ui,
                p,
                "Exchange contact links using a channel you already trust.",
            );
            if primary_button(ui, p, "Copy my contact link") {
                self.copy_contact_link(ui);
            }
            ui.add(
                TextEdit::singleline(&mut self.contact_uri_input)
                    .hint_text("Paste their p2pmsgr://contact/v1/… link")
                    .char_limit(2048)
                    .desired_width(f32::INFINITY),
            );
            if primary_button(ui, p, "Add contact")
                && let Some(chat) = self.chat.as_mut()
            {
                match chat.import_contact_uri(self.contact_uri_input.trim()) {
                    Ok(record) => {
                        self.contact_peer_id = record.peer().to_string();
                        self.contact_uri_input.zeroize();
                        self.profile_notice =
                            Some("Contact added. Verify each other before connecting.".to_owned());
                    }
                    Err(error) => self.chat_error = Some(error.to_string()),
                }
            }
        });
        let contacts = match self.chat.as_ref().map(|chat| chat.trusted_contacts()) {
            Some(Ok(contacts)) => contacts,
            Some(Err(error)) => {
                err_text(ui, p, error.to_string());
                return;
            }
            None => return,
        };
        ui.add_space(10.0);
        if contacts.is_empty() {
            muted(
                ui,
                p,
                "No contacts yet. Ask a friend to copy their contact link.",
            );
        }
        for contact in &contacts {
            let peer = contact.peer();
            let selected = self.contact_peer_id == peer.to_string();
            if ui
                .selectable_label(
                    selected,
                    format!(
                        "{} · {:?}",
                        crate::model::contact_name(&contacts, peer),
                        contact.state()
                    ),
                )
                .clicked()
            {
                self.contact_peer_id = peer.to_string();
                self.verification_offer.zeroize();
                self.verification_response.zeroize();
                self.verification_reply.zeroize();
                self.verification_sas.zeroize();
                self.verification_expected_sas = None;
                self.peer_address.zeroize();
            }
        }
        let Some(contact) = contacts
            .iter()
            .find(|c| c.peer().to_string() == self.contact_peer_id)
        else {
            return;
        };
        ui.separator();
        ui.heading(crate::model::contact_name(&contacts, contact.peer()));
        if matches!(
            contact.state(),
            p2p_identity::ContactTrustState::Changed | p2p_identity::ContactTrustState::Compromised
        ) {
            err_text(
                ui,
                p,
                "This contact's identity needs checking. Confirm the change with your friend before resetting trust.",
            );
            if ui.button("Reset trust and verify again").clicked()
                && let Some(chat) = self.chat.as_mut()
                && let Err(error) = chat.reset_contact_trust(contact.peer())
            {
                self.chat_error = Some(error.to_string());
            }
            return;
        }
        ui.collapsing("Verify contact", |ui| {
            self.render_verification(ui, p, contact.peer())
        });
        if contact.state() != p2p_identity::ContactTrustState::Verified {
            muted(
                ui,
                p,
                "Open “Verify contact” above. Both people must complete verification.",
            );
            return;
        }
        card(ui, p, |ui| {
            ui.label("Friend's connection address");
            muted(
                ui,
                p,
                "Ask your friend to copy their connection address from Profile.",
            );
            ui.add(
                TextEdit::singleline(&mut self.peer_address)
                    .hint_text("Paste connection address")
                    .char_limit(2048)
                    .desired_width(f32::INFINITY),
            );
            ui.horizontal(|ui| {
                if primary_button(ui, p, "Connect") {
                    self.dial_peer();
                }
                if ghost_button(ui, p, "Open chat") {
                    self.start_conversation();
                }
            });
            if let Some(chat) = self.chat.as_ref() {
                muted(ui, p, chat.connection_state().description());
            }
        });
    }

    fn copy_contact_link(&mut self, ui: &Ui) {
        if let Some(session) = self.session.as_ref() {
            let identity = session.identity();
            // The imported display name is public and is never a trust credential.
            let name = (!self.username.trim().is_empty()).then(|| self.username.trim().to_owned());
            match p2p_identity::ContactPayload::new(
                identity.peer_id(),
                identity.public_key().clone(),
                name,
            ) {
                Ok(contact) => {
                    ui.ctx().copy_text(contact.encode());
                    self.profile_notice =
                        Some("Contact link copied. Send it to your friend.".to_owned());
                }
                Err(error) => self.chat_error = Some(error.to_string()),
            }
        }
    }

    fn render_verification(&mut self, ui: &mut Ui, p: Palette, peer: p2p_chat::PeerId) {
        muted(
            ui,
            p,
            "Each person starts a request and answers the other's request. Compare codes by voice or in person.",
        );
        let Some(chat) = self.chat.as_mut() else {
            return;
        };
        if ui.button("1. Create my verification request").clicked() {
            match chat.begin_contact_verification(peer) {
                Ok(offer) => {
                    self.verification_offer = offer;
                    self.verification_response.zeroize();
                    self.verification_sas.zeroize();
                    self.verification_expected_sas = None;
                }
                Err(error) => self.chat_error = Some(error.to_string()),
            }
        }
        if !self.verification_offer.is_empty() && ui.button("Copy my request").clicked() {
            ui.ctx().copy_text(self.verification_offer.clone());
        }
        ui.label("2. Answer your friend's request");
        ui.add(
            TextEdit::multiline(&mut self.verification_reply)
                .desired_rows(2)
                .hint_text("Paste their verification request")
                .char_limit(131072)
                .desired_width(f32::INFINITY),
        );
        if ui.button("Copy response to their request").clicked() {
            // Keep the selected contact bound to this exchange.
            let result = p2p_identity::decode_verification_offer(self.verification_reply.trim())
                .map_err(p2p_chat::ChatError::from)
                .and_then(|offer| {
                    if offer.initiator != peer {
                        return Err(p2p_chat::ChatError::Verification(
                            "request is from another contact",
                        ));
                    }
                    chat.respond_to_contact_verification(self.verification_reply.trim())
                });
            match result {
                Ok(response) => {
                    match chat.contact_verification_sas(self.verification_reply.trim(), &response) {
                        Ok(sas) => {
                            ui.ctx().copy_text(response);
                            self.profile_notice = Some(format!(
                                "Response copied. Tell your friend this comparison code: {sas}"
                            ));
                        }
                        Err(error) => self.chat_error = Some(error.to_string()),
                    }
                }
                Err(error) => self.chat_error = Some(error.to_string()),
            }
        }
        ui.label("3. Finish your request");
        if ui
            .add(
                TextEdit::multiline(&mut self.verification_response)
                    .desired_rows(2)
                    .hint_text("Paste their response to your request")
                    .char_limit(131072)
                    .desired_width(f32::INFINITY),
            )
            .changed()
        {
            self.verification_expected_sas = None;
            self.verification_sas.zeroize();
        }
        if !self.verification_offer.is_empty() && !self.verification_response.is_empty() {
            if ui.button("Check response").clicked() {
                match chat.contact_verification_sas(
                    &self.verification_offer,
                    self.verification_response.trim(),
                ) {
                    Ok(sas) => self.verification_expected_sas = Some(sas),
                    Err(error) => {
                        self.verification_expected_sas = None;
                        self.chat_error = Some(error.to_string());
                    }
                }
            }
            if let Some(sas) = &self.verification_expected_sas {
                ui.label(RichText::new(format!("Your comparison code: {sas}")).strong());
                muted(
                    ui,
                    p,
                    "Ask your friend to read their code aloud, then enter it below.",
                );
                ui.add(
                    TextEdit::singleline(&mut self.verification_sas)
                        .hint_text("Code read by your friend")
                        .char_limit(128),
                );
                if ui.button("Confirm matching code").clicked() {
                    match chat.complete_contact_verification(
                        self.verification_response.trim(),
                        &self.verification_sas,
                    ) {
                        Ok(_) => {
                            self.profile_notice = Some("Contact verified. Your friend must also finish their request before you connect.".to_owned());
                            self.verification_offer.zeroize();
                            self.verification_response.zeroize();
                            self.verification_sas.zeroize();
                            self.verification_expected_sas = None;
                        }
                        Err(error) => self.chat_error = Some(error.to_string()),
                    }
                }
            }
        }
        ui.collapsing("What does verification check?", |ui| {
            muted(ui, p, crate::model::contact_verification_scope_notice());
        });
    }
}
