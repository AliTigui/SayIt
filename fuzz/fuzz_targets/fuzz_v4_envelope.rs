#![no_main]

use libfuzzer_sys::fuzz_target;
use p2p_messaging::{EnvelopeV4, V4_MAC_LEN};

fuzz_target!(|data: &[u8]| {
    let Ok(envelope) = EnvelopeV4::from_bytes(data) else {
        return;
    };
    let _ = format!("{envelope:?}");

    // Parsing must not authenticate a frame. A fixed key is used only to make
    // malformed MAC paths run; it is never a production key or stored secret.
    let _ = envelope.verify_mac(&[0u8; V4_MAC_LEN]);

    // A parsed frame must canonicalize exactly to itself.
    let encoded = envelope.to_bytes().expect("parsed envelope encodes");
    let decoded = EnvelopeV4::from_bytes(&encoded).expect("encoded envelope decodes");
    assert_eq!(decoded, envelope);
});
