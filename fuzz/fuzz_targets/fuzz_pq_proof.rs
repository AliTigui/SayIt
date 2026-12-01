#![no_main]

use libfuzzer_sys::fuzz_target;
use p2p_identity::PqIdentityProof;

fuzz_target!(|data: &[u8]| {
    let _ = PqIdentityProof::from_bytes(data);
});