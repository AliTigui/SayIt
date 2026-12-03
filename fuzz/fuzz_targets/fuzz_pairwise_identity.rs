#![no_main]

use libfuzzer_sys::fuzz_target;
use p2p_identity::{PairwiseIdentityRecord, unix_time_seconds};
fuzz_target!(|data: &[u8]| {
    if let Ok(record) = PairwiseIdentityRecord::from_bytes(data) {
        let generation = record.generation();
        assert!(generation > 0);
        assert!(record.check_generation(generation).is_ok());
        assert!(record.check_generation(generation - 1).is_err());
        let encoded = record.to_bytes().expect("validated record encodes");
        let decoded = PairwiseIdentityRecord::from_bytes(&encoded).expect("record round trip");
        assert_eq!(decoded.generation(), generation);
        assert_eq!(decoded.peer(), record.peer());
        assert_eq!(decoded.pairwise_peer(), record.pairwise_peer());
        let revoked = decoded.revoke().expect("revoke synthetic record");
        let now = unix_time_seconds();
        assert!(revoked.validate_at(now).is_ok());
        assert!(revoked.validate_active_at(now).is_err());
    }
});
