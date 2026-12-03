impl MessengerController {
    pub fn connection_state(&self) -> &ConnectionState {
        self.network.state()
    }

    pub fn listen_addresses(&self) -> Vec<libp2p::Multiaddr> {
        self.network.listen_addresses()
    }

    /// Snapshot of configured optional network capabilities and observed facts.
    /// Configuration fields are local settings; observed fields change only
    /// after the worker receives the corresponding libp2p event.
    pub fn network_privacy_status(&self) -> &NetworkPrivacyStatus {
        self.network.privacy_status()
    }

    /// Latest Arti-derived Tor status. This is a snapshot of real status APIs,
    /// never a simulated readiness value.
    pub fn network_tor_status(&self) -> TorStatus {
        self.network.tor_status()
    }

    /// Dial an address the user supplied and remember it for bounded redial.
    /// The initial dial does not count against the automatic retry limit.
    pub fn connect(&mut self, address: Multiaddr) -> Result<(), ChatError> {
        let peer = address_peer(&address)?;
        self.network.dial(address.clone())?;
        self.dialed_addresses.insert(peer, address);
        self.redial.insert(peer, RedialSlot::Dialing { attempt: 0 });
        Ok(())
    }

    /// Connect to a PeerId through the configured relay-only route. The user
    /// supplies only a destination PeerId; the worker builds the circuit from
    /// configured relays and rejects any direct fallback path.
    pub fn connect_relayed(&mut self, peer: PeerId) -> Result<(), ChatError> {
        let address = self.network.relayed_address(peer)?;
        self.network.dial_relayed(peer)?;
        self.dialed_addresses.insert(peer, address);
        self.redial.insert(peer, RedialSlot::Dialing { attempt: 0 });
        Ok(())
    }

    /// Drop every live connection and suppress automatic redial until the user
    /// supplies a fresh explicit address.
    pub fn disconnect_all(&mut self) -> Result<(), ChatError> {
        self.network.disconnect_all()?;
        for slot in self.redial.values_mut() {
            *slot = RedialSlot::Suppressed;
        }
        self.connected_peers.clear();
        Ok(())
    }

    /// Drain all pending transport events. Invalid or rejected events are
    /// surfaced through [`Self::last_error`]; they never create fake state.
    pub fn poll(&mut self) {
        self.sweep_transfer_timeouts();
        let mut actions = Vec::new();
        while let Some(state) = self.network.poll_event() {
            match state {
                ConnectionState::Connected { peers } => {
                    let observed: BTreeSet<PeerId> = peers
                        .into_iter()
                        .filter_map(|peer| self.logical_peer_for_transport(peer).ok())
                        .collect();
                    self.connected_peers = observed.clone();
                    actions.extend(observed.into_iter().map(ConnectionAction::Connected));
                }
                ConnectionState::Disconnected { peer } => {
                    if let Ok(peer) = self.logical_peer_for_transport(peer) {
                        self.connected_peers.remove(&peer);
                        actions.push(ConnectionAction::Disconnected(peer));
                    }
                }
                ConnectionState::Failed {
                    peer: Some(peer), ..
                } => {
                    if let Ok(peer) = self.logical_peer_for_transport(peer) {
                        actions.push(ConnectionAction::DialFailed(peer));
                    }
                }
                _ => {}
            }
        }
        while let Some(event) = self.network.poll_setup_event() {
            if let Err(error) = self.handle_setup_event(event) {
                self.last_error = Some(error.to_string());
            }
        }
        while let Some(event) = self.network.poll_message_event() {
            if let Err(error) = self.handle_message_event(event) {
                self.last_error = Some(error.to_string());
            }
        }
        while let Some(event) = self.network.poll_file_event() {
            if let Err(error) = self.handle_file_event(event) {
                self.last_error = Some(error.to_string());
            }
        }
        // Control frames have no application semantics yet. Drain the bounded
        // queue so transport health cannot stall, but never invent a capability
        // or delivery state from an opaque control frame.
        while self.network.poll_control_event().is_some() {}
        // Discovery, relay, NAT, and identify observations only update the
        // network's cached privacy snapshot. They are never promoted to saved
        // contacts, verified peers, connections, or NAT reachability claims.
        while self.network.poll_discovery_event().is_some() {}
        while self.network.poll_relay_event().is_some() {}
        while self.network.poll_nat_event().is_some() {}
        while self.network.poll_identify_event().is_some() {}
        while let Some(event) = self.network.poll_tor_event() {
            // Arti bootstrap failures are real transport errors; they never
            // become connectivity, readiness, or trust state.
            if let TorEvent::Error { reason } = event {
                self.last_error = Some(format!("Tor bootstrap error: {reason}"));
            }
        }
        for action in actions {
            match action {
                ConnectionAction::Connected(peer) => {
                    if self.redial.contains_key(&peer) {
                        self.redial.insert(peer, RedialSlot::Idle);
                    }
                    // Retry only after an observed Connected event for that
                    // peer. `retry_queued` rechecks the cached network state in
                    // case a Disconnected event arrived later in this batch.
                    if let Err(error) = self.retry_queued(&peer) {
                        self.last_error = Some(error.to_string());
                    }
                    self.retry_group_requests(&peer);
                }
                ConnectionAction::Disconnected(peer) => self.schedule_retry(&peer),
                ConnectionAction::DialFailed(peer) => {
                    if !self.is_connected(&peer) {
                        self.schedule_retry(&peer);
                    }
                }
            }
        }
        self.update_redial();
        // Library-owned, bounded refresh scheduling. Runs after event drains so
        // connectivity and ack state are current, and never from inside an
        // inbound handler. Peer frames cannot supply timing or start a commit.
        self.maybe_retry_pending_update();
        self.maybe_refresh_due_key();
    }

    pub fn last_error(&self) -> Option<&str> {
        self.last_error.as_deref()
    }

    pub fn clear_error(&mut self) {
        self.last_error = None;
    }

    /// Honest redial intent for a saved peer address. This is local scheduler
    /// state and never substitutes for an observed `ConnectionState`.
    pub fn redial_state(&self, peer: &PeerId) -> RedialState {
        let Some(slot) = self.redial.get(peer) else {
            return RedialState::NoSavedAddress;
        };
        match slot {
            RedialSlot::Idle => RedialState::Idle,
            RedialSlot::Suppressed => RedialState::Suppressed,
            RedialSlot::Scheduled {
                attempt,
                delay,
                deadline,
            } => RedialState::Scheduled {
                attempt: *attempt,
                delay: *delay,
                remaining: deadline.saturating_duration_since(Instant::now()),
            },
            RedialSlot::Dialing { attempt } => RedialState::Dialing { attempt: *attempt },
            RedialSlot::Exhausted { attempts } => RedialState::Exhausted {
                attempts: *attempts,
            },
        }
    }

    /// Peers whose addresses were explicitly supplied by the user. No address
    /// is added by discovery, defaults, or redial itself.
    pub fn redial_peers(&self) -> Vec<PeerId> {
        self.dialed_addresses.keys().copied().collect()
    }

    fn schedule_retry(&mut self, peer: &PeerId) {
        if self.redial_config.max_attempts == 0 || !self.dialed_addresses.contains_key(peer) {
            return;
        }
        let slot = self.redial.get(peer).cloned().unwrap_or(RedialSlot::Idle);
        let attempt = match slot {
            RedialSlot::Idle => 1,
            RedialSlot::Dialing { attempt } => attempt.saturating_add(1),
            RedialSlot::Scheduled { .. }
            | RedialSlot::Suppressed
            | RedialSlot::Exhausted { .. } => return,
        };
        if attempt > self.redial_config.max_attempts {
            self.redial.insert(
                *peer,
                RedialSlot::Exhausted {
                    attempts: self.redial_config.max_attempts,
                },
            );
            return;
        }
        let delay = backoff_delay(&self.redial_config, attempt);
        self.redial.insert(
            *peer,
            RedialSlot::Scheduled {
                attempt,
                delay,
                deadline: Instant::now() + delay,
            },
        );
    }

    fn update_redial(&mut self) {
        let now = Instant::now();
        let peers: Vec<PeerId> = self.redial.keys().copied().collect();
        for peer in peers {
            let attempt = match self.redial.get(&peer).cloned() {
                Some(RedialSlot::Scheduled {
                    attempt, deadline, ..
                }) if now >= deadline => attempt,
                _ => continue,
            };
            // Cached addresses belong to the global worker. A migrated
            // contact must reconnect through its dedicated route instead.
            match self.requires_pairwise_route(&peer) {
                Ok(false) => {}
                Ok(true) => {
                    self.redial.insert(peer, RedialSlot::Suppressed);
                    continue;
                }
                Err(error) => {
                    self.last_error = Some(error.to_string());
                    self.redial.insert(peer, RedialSlot::Suppressed);
                    continue;
                }
            }
            if self.is_connected(&peer) {
                self.redial.insert(peer, RedialSlot::Idle);
                continue;
            }
            let Some(address) = self.dialed_addresses.get(&peer).cloned() else {
                continue;
            };
            self.redial.insert(peer, RedialSlot::Dialing { attempt });
            if let Err(error) = self.network.dial(address) {
                // Keep the attempt number so the next scheduling step advances
                // instead of restarting at attempt one forever.
                self.redial.insert(peer, RedialSlot::Dialing { attempt });
                self.last_error = Some(error.to_string());
                self.schedule_retry(&peer);
            }
        }
    }
}
