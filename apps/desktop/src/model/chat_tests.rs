#[test]
fn saved_routes_round_trip_and_corrupt_settings_never_enable_direct_fallback() {
    for options in [
        NetworkOptions::default(),
        NetworkOptions::direct(),
        NetworkOptions {
            transport_mode: TransportPrivacyMode::ExternalSocks5,
            socks5_proxy: "127.0.0.1:9050".to_owned(),
            ..NetworkOptions::default()
        },
    ] {
        let saved = options.saved_value().expect("valid settings");
        assert_eq!(
            NetworkOptions::from_saved_value(&saved).expect("restore"),
            options
        );
    }
    for invalid in [
        "",
        "direct",
        "unknown\n",
        "external-socks5\n",
        "managed-tor\n127.0.0.1:9050",
        "direct\nmalformed",
    ] {
        assert!(
            NetworkOptions::from_saved_value(invalid).is_err(),
            "{invalid:?}"
        );
    }
}

#[test]
fn composer_waits_for_join_update_and_channel_readiness() {
    let peer = Identity::generate().expect("identity").peer_id();
    let mut info = ConversationInfo {
        conversation_id: [1; 16],
        peer,
        admin: peer,
        members: vec![peer],
        epoch: 1,
        status: ConversationStatus::WelcomeSent,
        pending_operation: None,
        active_channel: Some([2; 16]),
        channels: vec![ChannelInfo {
            channel_id: [2; 16],
            name: "general".to_owned(),
            creator: peer,
            members: vec![peer],
            revision: 1,
            policy_acknowledged: true,
            group_status: ChannelGroupStatus::DefaultOnParent,
        }],
    };
    assert!(composer_block_reason(&info).is_some());
    info.status = ConversationStatus::Joined;
    assert!(composer_block_reason(&info).is_none());
    info.pending_operation = Some(GroupOperation::Update);
    assert!(composer_block_reason(&info).is_some());
    info.pending_operation = None;
    info.channels[0].group_status = ChannelGroupStatus::DerivedSettingUp { awaited: 1 };
    assert!(composer_block_reason(&info).is_some());
    info.channels[0].group_status = ChannelGroupStatus::DerivedReady;
    assert!(composer_block_reason(&info).is_none());
    info.active_channel = Some([9; 16]);
    assert!(composer_block_reason(&info).is_some());
}

#[test]
fn transport_success_is_not_displayed_as_delivery() {
    assert_eq!(delivery_label(p2p_chat::DeliveryState::SentToPeer), "Sent");
    assert_eq!(
        delivery_label(p2p_chat::DeliveryState::Delivered),
        "Delivered"
    );
    assert_ne!(delivery_label(p2p_chat::DeliveryState::Queued), "Delivered");
}
