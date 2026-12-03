#![no_main]

use libfuzzer_sys::fuzz_target;
use p2p_identity::{PairwiseEndpointAnnouncement, PairwiseRemotePeerRecord, PairwiseRouteRecord};
fuzz_target!(|data: &[u8]| {
    if let Ok(record) = PairwiseRouteRecord::from_bytes(data) {
        let bytes = record.to_bytes().expect("parsed route encodes");
        let decoded = PairwiseRouteRecord::from_bytes(&bytes).expect("route round trip");
        assert_eq!(decoded.generation(), record.generation());
        assert_eq!(decoded.pairwise_peer(), record.pairwise_peer());
    }
    if let Ok(record) = PairwiseRemotePeerRecord::from_bytes(data) {
        let bytes = record.to_bytes().expect("parsed remote route encodes");
        let decoded = PairwiseRemotePeerRecord::from_bytes(&bytes).expect("remote route round trip");
        assert_eq!(decoded.remote_transport_peer(), record.remote_transport_peer());
    }
    if let Ok(record) = PairwiseEndpointAnnouncement::from_bytes(data) {
        let bytes = record.to_bytes().expect("parsed announcement encodes");
        let decoded = PairwiseEndpointAnnouncement::from_bytes(&bytes).expect("announcement round trip");
        assert_eq!(decoded, record);
    }
});
