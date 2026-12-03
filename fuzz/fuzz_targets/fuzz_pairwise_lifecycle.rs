#![no_main]

use libfuzzer_sys::fuzz_target;
use p2p_identity::{Identity, PairwiseIdentityRecord, PairwiseIdentityState, unix_time_seconds};

// Ephemeral synthetic identities only: no application keys or private corpus.
thread_local! {
    static FIXTURE: (Identity, PairwiseIdentityRecord) = {
        let root = Identity::generate().expect("synthetic root");
        let peer = Identity::generate().expect("synthetic peer").peer_id();
        let record = PairwiseIdentityRecord::new_random(&root, peer, unix_time_seconds())
            .expect("synthetic relationship");
        (root, record)
    };
}

fuzz_target!(|data: &[u8]| {
    FIXTURE.with(|(root, initial)| {
        let mut current = initial.clone();
        let now = unix_time_seconds();
        // Bound expensive PQ key generation and validation per input.
        for op in data.iter().take(8) {
            let was_active = current.state() == PairwiseIdentityState::Active;
            match op % 4 {
                0 => match current.rotate(root, now) {
                    Ok(next) => {
                        assert!(was_active);
                        assert_eq!(next.generation(), current.generation() + 1);
                        assert_eq!(next.relationship_id(), current.relationship_id());
                        assert_ne!(next.pairwise_peer(), current.pairwise_peer());
                        assert!(next.check_generation(current.generation()).is_err());
                        current = next;
                    }
                    Err(_) => assert!(!was_active),
                },
                1 => current = current.revoke().expect("revoke"),
                2 => {
                    let encoded = current.to_bytes().expect("encode");
                    let next = PairwiseIdentityRecord::from_bytes(&encoded).expect("decode");
                    assert_eq!(next.state(), current.state());
                    assert_eq!(next.generation(), current.generation());
                    current = next;
                }
                _ => {
                    assert!(current.check_generation(current.generation() - 1).is_err());
                    assert!(current.check_generation(current.generation()).is_ok());
                }
            }
            assert_eq!(current.validate_active_at(now).is_ok(),
                current.state() == PairwiseIdentityState::Active);
        }
    });
});
