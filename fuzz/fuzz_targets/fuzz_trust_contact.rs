#![no_main]

use libfuzzer_sys::fuzz_target;
use p2p_identity::{
    TrustedContactRecord, decode_verification_offer, decode_verification_response,
    encode_verification_offer, encode_verification_response,
};

fuzz_target!(|data: &[u8]| {
    if let Ok(record) = TrustedContactRecord::from_bytes(data) {
        let _ = format!("{record:?}");
        let _ = record.state();
        let _ = record.peer();
    }

    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    if let Ok(offer) = decode_verification_offer(text) {
        let encoded = encode_verification_offer(&offer).expect("decoded offer encodes");
        let decoded =
            decode_verification_offer(&encoded).expect("encoded offer decodes canonically");
        assert_eq!(decoded, offer);
    }
    if let Ok(response) = decode_verification_response(text) {
        let encoded = encode_verification_response(&response).expect("decoded response encodes");
        let decoded =
            decode_verification_response(&encoded).expect("encoded response decodes canonically");
        assert_eq!(decoded, response);
    }
});
