#![no_main]

use libfuzzer_sys::fuzz_target;
use p2p_identity::{IdentityCertificate, IdentityProof, RotationRecord};
fuzz_target!(|data: &[u8]| {
    if let Ok(cert) = IdentityCertificate::from_bytes(data) {
        assert_eq!(cert.to_bytes().as_slice(), data);
        let _ = cert.validate_at(cert.issued_at(), cert.issuer());
    }
    if let Ok(proof) = IdentityProof::from_bytes(data) {
        let encoded = proof.to_bytes();
        let decoded = IdentityProof::from_bytes(&encoded).expect("proof round trip");
        assert_eq!(decoded.to_bytes(), encoded);
        let _ = proof.validate();
    }
    if let Ok(rotation) = RotationRecord::from_bytes(data) {
        assert_eq!(rotation.to_bytes().as_slice(), data);
        let _ = rotation.validate(rotation.issued_at());
    }
});
