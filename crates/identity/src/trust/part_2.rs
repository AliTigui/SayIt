/// Accept the displayed grouping plus case-insensitive hex input, but require
/// exactly ten hexadecimal digits so comparison is always the same length.
fn normalize_sas(value: &str) -> Option<[u8; SAS_HEX_DIGITS]> {
    let mut digits = [0u8; SAS_HEX_DIGITS];
    let mut index = 0;
    for byte in value.bytes() {
        let digit = match byte {
            b'0'..=b'9' => byte,
            b'a'..=b'f' => byte - (b'a' - b'A'),
            b'A'..=b'F' => byte,
            b'-' | b' ' => continue,
            _ => return None,
        };
        if index == SAS_HEX_DIGITS {
            return None;
        }
        digits[index] = digit;
        index += 1;
    }
    (index == SAS_HEX_DIGITS).then_some(digits)
}

fn offer_signing_bytes(
    peer: &PeerId,
    nonce: &[u8; 32],
    issued_at: u64,
    classical_proof: &[u8],
    pq_proof: &[u8],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(128 + classical_proof.len() + pq_proof.len());
    out.extend_from_slice(OFFER_CONTEXT);
    put_len_prefixed_unchecked(&mut out, &peer.to_bytes(), 2);
    out.extend_from_slice(nonce);
    put_u64(&mut out, issued_at);
    put_len_prefixed_unchecked(&mut out, classical_proof, 4);
    put_len_prefixed_unchecked(&mut out, pq_proof, 4);
    out
}

fn transcript_bytes(
    offer_hash: &[u8; 32],
    initiator: &PeerId,
    responder: &PeerId,
    nonce: &[u8; 32],
    issued_at: u64,
    classical_proof: &[u8],
    pq_proof: &[u8],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(192 + classical_proof.len() + pq_proof.len());
    out.extend_from_slice(TRANSCRIPT_CONTEXT);
    out.extend_from_slice(offer_hash);
    put_len_prefixed_unchecked(&mut out, &initiator.to_bytes(), 2);
    put_len_prefixed_unchecked(&mut out, &responder.to_bytes(), 2);
    out.extend_from_slice(nonce);
    put_u64(&mut out, issued_at);
    put_len_prefixed_unchecked(&mut out, classical_proof, 4);
    put_len_prefixed_unchecked(&mut out, pq_proof, 4);
    out
}

fn derive_sas(
    offer_hash: &[u8; 32],
    transcript_hash: &[u8; 32],
    offer_signature: &[u8],
    offer_pq_signature: &[u8],
    response_signature: &[u8],
    response_pq_signature: &[u8],
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(SAS_CONTEXT);
    hasher.update(offer_hash);
    hasher.update(transcript_hash);
    for value in [
        offer_signature,
        offer_pq_signature,
        response_signature,
        response_pq_signature,
    ] {
        hasher.update((value.len() as u32).to_be_bytes());
        hasher.update(value);
    }
    let digest = hasher.finalize();
    let hex: String = digest[..5]
        .iter()
        .map(|byte| format!("{byte:02X}"))
        .collect();
    format!("{}-{}", &hex[..5], &hex[5..])
}

fn follow_root(
    trusted_root: &[u8; 32],
    proof_bytes: &[u8],
    current_root: &[u8; 32],
    now: u64,
) -> Result<bool, IdentityError> {
    if trusted_root == &ZERO_ROOT {
        return Ok(true);
    }
    if trusted_root == current_root {
        return Ok(false);
    }
    let proof = IdentityProof::from_bytes(proof_bytes)?;
    let mut expected = *trusted_root;
    for rotation in proof.rotations() {
        rotation.validate(now)?;
        if rotation.previous_root() != expected || rotation.next_root() == expected {
            return Err(IdentityError::InvalidRotation(
                "root rotation chain does not reach current root".to_owned(),
            ));
        }
        expected = rotation.next_root();
        if expected == *current_root {
            return Ok(true);
        }
    }
    Err(IdentityError::VerificationRejected(
        "identity root changed without a valid trusted rotation chain",
    ))
}

fn validate_offer_structure(offer: &VerificationOffer) -> Result<(), IdentityError> {
    check_nonce(&offer.nonce)?;
    if offer.initiator == offer.responder {
        return Err(IdentityError::VerificationRejected(
            "cannot verify yourself",
        ));
    }
    if offer.classical_proof.len() > MAX_IDENTITY_PROOF_BYTES
        || offer.pq_proof.len() > MAX_PQ_IDENTITY_PROOF_BYTES
    {
        return Err(IdentityError::InvalidVerification(
            "proof exceeds bound".to_owned(),
        ));
    }
    if offer.signature.len() != CLASSICAL_SIGNATURE_BYTES
        || offer.pq_signature.len() != PQ_SIGNATURE_BYTES
    {
        return Err(IdentityError::InvalidVerification(
            "signature has wrong length".to_owned(),
        ));
    }
    Ok(())
}

fn validate_response_structure(response: &VerificationResponse) -> Result<(), IdentityError> {
    check_nonce(&response.nonce)?;
    if response.initiator == response.responder {
        return Err(IdentityError::VerificationRejected(
            "cannot verify yourself",
        ));
    }
    if response.classical_proof.len() > MAX_IDENTITY_PROOF_BYTES
        || response.pq_proof.len() > MAX_PQ_IDENTITY_PROOF_BYTES
    {
        return Err(IdentityError::InvalidVerification(
            "proof exceeds bound".to_owned(),
        ));
    }
    if response.signature.len() != CLASSICAL_SIGNATURE_BYTES
        || response.pq_signature.len() != PQ_SIGNATURE_BYTES
    {
        return Err(IdentityError::InvalidVerification(
            "signature has wrong length".to_owned(),
        ));
    }
    Ok(())
}

fn check_nonce(nonce: &[u8; 32]) -> Result<(), IdentityError> {
    if nonce.iter().all(|byte| *byte == 0) {
        return Err(IdentityError::InvalidVerification(
            "nonce must be freshly random".to_owned(),
        ));
    }
    Ok(())
}

fn check_freshness(issued_at: u64, now: u64) -> Result<(), IdentityError> {
    if issued_at > now.saturating_add(MAX_VERIFICATION_SKEW_SECS)
        || now.saturating_sub(issued_at) > MAX_VERIFICATION_SKEW_SECS
    {
        return Err(IdentityError::VerificationRejected(
            "verification payload is stale or from the future",
        ));
    }
    Ok(())
}

fn random_nonce() -> Result<[u8; 32], IdentityError> {
    let mut nonce = [0u8; 32];
    getrandom::fill(&mut nonce).map_err(|_| IdentityError::Randomness)?;
    Ok(nonce)
}

fn validate_name(name: Option<String>) -> Result<Option<String>, IdentityError> {
    match name {
        Some(value) => {
            if value.trim().is_empty() || value.chars().count() > MAX_TRUSTED_NAME_CHARS {
                return Err(IdentityError::InvalidTrustedContact(
                    "display name is empty or too long".to_owned(),
                ));
            }
            if value.chars().any(is_unsafe_display_char) {
                return Err(IdentityError::InvalidTrustedContact(
                    "display name contains a control or formatting character".to_owned(),
                ));
            }
            Ok(Some(value))
        }
        None => Ok(None),
    }
}

fn is_unsafe_display_char(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{200B}'..='\u{200F}'
                | '\u{202A}'..='\u{202E}'
                | '\u{2060}'..='\u{206F}'
                | '\u{FEFF}'
        )
}

fn put_u16(out: &mut Vec<u8>, value: u16) {
    out.extend_from_slice(&value.to_be_bytes());
}

fn put_u32(out: &mut Vec<u8>, value: u32) {
    out.extend_from_slice(&value.to_be_bytes());
}

fn put_u64(out: &mut Vec<u8>, value: u64) {
    out.extend_from_slice(&value.to_be_bytes());
}

fn put_len_prefixed(out: &mut Vec<u8>, value: &[u8], width: usize) -> Result<(), IdentityError> {
    match width {
        2 => {
            let len = u16::try_from(value.len()).map_err(|_| {
                IdentityError::InvalidTrustedContact("field exceeds u16 bound".to_owned())
            })?;
            put_u16(out, len);
        }
        4 => {
            let len = u32::try_from(value.len()).map_err(|_| {
                IdentityError::InvalidTrustedContact("field exceeds u32 bound".to_owned())
            })?;
            put_u32(out, len);
        }
        _ => {
            return Err(IdentityError::InvalidTrustedContact(
                "unsupported field width".to_owned(),
            ));
        }
    }
    out.extend_from_slice(value);
    Ok(())
}

fn put_len_prefixed_unchecked(out: &mut Vec<u8>, value: &[u8], width: usize) {
    match width {
        2 => put_u16(out, value.len() as u16),
        4 => put_u32(out, value.len() as u32),
        _ => unreachable!("fixed internal field width"),
    }
}

fn encode_offer(offer: &VerificationOffer) -> Result<Vec<u8>, IdentityError> {
    validate_offer_structure(offer)?;
    let mut out = Vec::with_capacity(256 + offer.classical_proof.len() + offer.pq_proof.len());
    out.extend_from_slice(OFFER_MAGIC);
    out.push(VERIFICATION_VERSION);
    put_u64(&mut out, offer.issued_at);
    put_len_prefixed(&mut out, &offer.initiator.to_bytes(), 2)?;
    put_len_prefixed(&mut out, &offer.responder.to_bytes(), 2)?;
    out.extend_from_slice(&offer.nonce);
    put_len_prefixed(&mut out, &offer.classical_proof, 4)?;
    put_len_prefixed(&mut out, &offer.pq_proof, 4)?;
    put_len_prefixed(&mut out, &offer.signature, 2)?;
    put_len_prefixed(&mut out, &offer.pq_signature, 2)?;
    if out.len() > MAX_VERIFICATION_MESSAGE_BYTES {
        return Err(IdentityError::InvalidVerification(
            "offer exceeds bound".to_owned(),
        ));
    }
    Ok(out)
}

fn decode_offer(bytes: &[u8]) -> Result<VerificationOffer, IdentityError> {
    let mut cursor = Cursor::new(bytes);
    if cursor.take_fixed(OFFER_MAGIC.len())? != OFFER_MAGIC {
        return Err(IdentityError::InvalidVerification(
            "bad offer magic".to_owned(),
        ));
    }
    if cursor.take_u8()? != VERIFICATION_VERSION {
        return Err(IdentityError::InvalidVerification(
            "unsupported offer version".to_owned(),
        ));
    }
    let issued_at = cursor.take_u64()?;
    let initiator = parse_peer(cursor.take_len_prefixed(2)?)?;
    let responder = parse_peer(cursor.take_len_prefixed(2)?)?;
    let nonce: [u8; 32] = cursor
        .take_fixed(32)?
        .try_into()
        .expect("fixed 32-byte nonce");
    let classical_proof = cursor.take_len_prefixed(4)?.to_vec();
    let pq_proof = cursor.take_len_prefixed(4)?.to_vec();
    let signature = cursor.take_len_prefixed(2)?.to_vec();
    let pq_signature = cursor.take_len_prefixed(2)?.to_vec();
    if !cursor.is_empty() {
        return Err(IdentityError::InvalidVerification(
            "trailing offer bytes".to_owned(),
        ));
    }
    let offer = VerificationOffer {
        initiator,
        responder,
        nonce,
        issued_at,
        classical_proof,
        pq_proof,
        signature,
        pq_signature,
    };
    validate_offer_structure(&offer)?;
    Ok(offer)
}

fn encode_response(response: &VerificationResponse) -> Result<Vec<u8>, IdentityError> {
    validate_response_structure(response)?;
    let mut out =
        Vec::with_capacity(320 + response.classical_proof.len() + response.pq_proof.len());
    out.extend_from_slice(RESPONSE_MAGIC);
    out.push(VERIFICATION_VERSION);
    put_u64(&mut out, response.issued_at);
    put_len_prefixed(&mut out, &response.initiator.to_bytes(), 2)?;
    put_len_prefixed(&mut out, &response.responder.to_bytes(), 2)?;
    out.extend_from_slice(&response.offer_hash);
    out.extend_from_slice(&response.nonce);
    put_len_prefixed(&mut out, &response.classical_proof, 4)?;
    put_len_prefixed(&mut out, &response.pq_proof, 4)?;
    put_len_prefixed(&mut out, &response.signature, 2)?;
    put_len_prefixed(&mut out, &response.pq_signature, 2)?;
    if out.len() > MAX_VERIFICATION_MESSAGE_BYTES {
        return Err(IdentityError::InvalidVerification(
            "response exceeds bound".to_owned(),
        ));
    }
    Ok(out)
}

fn decode_response(bytes: &[u8]) -> Result<VerificationResponse, IdentityError> {
    let mut cursor = Cursor::new(bytes);
    if cursor.take_fixed(RESPONSE_MAGIC.len())? != RESPONSE_MAGIC {
        return Err(IdentityError::InvalidVerification(
            "bad response magic".to_owned(),
        ));
    }
    if cursor.take_u8()? != VERIFICATION_VERSION {
        return Err(IdentityError::InvalidVerification(
            "unsupported response version".to_owned(),
        ));
    }
    let issued_at = cursor.take_u64()?;
    let initiator = parse_peer(cursor.take_len_prefixed(2)?)?;
    let responder = parse_peer(cursor.take_len_prefixed(2)?)?;
    let offer_hash: [u8; 32] = cursor
        .take_fixed(32)?
        .try_into()
        .expect("fixed 32-byte offer hash");
    let nonce: [u8; 32] = cursor
        .take_fixed(32)?
        .try_into()
        .expect("fixed 32-byte nonce");
    let classical_proof = cursor.take_len_prefixed(4)?.to_vec();
    let pq_proof = cursor.take_len_prefixed(4)?.to_vec();
    let signature = cursor.take_len_prefixed(2)?.to_vec();
    let pq_signature = cursor.take_len_prefixed(2)?.to_vec();
    if !cursor.is_empty() {
        return Err(IdentityError::InvalidVerification(
            "trailing response bytes".to_owned(),
        ));
    }
    let response = VerificationResponse {
        initiator,
        responder,
        offer_hash,
        nonce,
        issued_at,
        classical_proof,
        pq_proof,
        signature,
        pq_signature,
    };
    validate_response_structure(&response)?;
    Ok(response)
}

fn parse_peer(bytes: &[u8]) -> Result<PeerId, IdentityError> {
    PeerId::from_bytes(bytes)
        .map_err(|_| IdentityError::InvalidVerification("invalid PeerId".to_owned()))
}

struct Cursor<'a> {
    bytes: &'a [u8],
}

impl<'a> Cursor<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes }
    }

    fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    fn take_u8(&mut self) -> Result<u8, IdentityError> {
        let byte = *self
            .bytes
            .first()
            .ok_or_else(|| IdentityError::InvalidVerification("truncated field".to_owned()))?;
        self.bytes = &self.bytes[1..];
        Ok(byte)
    }

    fn take_u64(&mut self) -> Result<u64, IdentityError> {
        let raw: [u8; 8] = self
            .take_fixed(8)?
            .try_into()
            .expect("fixed 8-byte integer");
        Ok(u64::from_be_bytes(raw))
    }

    fn take_fixed(&mut self, len: usize) -> Result<&'a [u8], IdentityError> {
        if self.bytes.len() < len {
            return Err(IdentityError::InvalidVerification(
                "truncated field".to_owned(),
            ));
        }
        let (head, tail) = self.bytes.split_at(len);
        self.bytes = tail;
        Ok(head)
    }

    fn take_len_prefixed(&mut self, width: usize) -> Result<&'a [u8], IdentityError> {
        let len = match width {
            2 => {
                let raw: [u8; 2] = self.take_fixed(2)?.try_into().expect("fixed 2-byte length");
                usize::from(u16::from_be_bytes(raw))
            }
            4 => {
                let raw: [u8; 4] = self.take_fixed(4)?.try_into().expect("fixed 4-byte length");
                usize::try_from(u32::from_be_bytes(raw)).map_err(|_| {
                    IdentityError::InvalidVerification("field length is too large".to_owned())
                })?
            }
            _ => {
                return Err(IdentityError::InvalidVerification(
                    "unsupported field width".to_owned(),
                ));
            }
        };
        self.take_fixed(len)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Identity, RootKey};

    fn now() -> u64 {
        crate::unix_time_seconds()
    }

    fn paired_identities() -> (Identity, Identity) {
        (
            Identity::generate().expect("alice"),
            Identity::generate().expect("bob"),
        )
    }

    fn unverified_record(identity: &Identity) -> TrustedContactRecord {
        TrustedContactRecord::new_unverified(
            identity.peer_id(),
            identity.public_key_bytes(),
            Some("peer".to_owned()),
        )
        .expect("record")
    }

    #[test]
    fn record_round_trip_is_public_only_and_strict() {
        let (alice, _bob) = paired_identities();
        let mut record = unverified_record(&alice);
        let encoded = record.to_bytes().expect("encode");
        let decoded = TrustedContactRecord::from_bytes(&encoded).expect("decode");
        assert_eq!(decoded, record);
        let debug = format!("{record:?}");
        assert!(!debug.contains("private"));
        assert!(
            !debug.contains(
                &alice
                    .initial_root()
                    .iter()
                    .map(|b| format!("{b:02x}"))
                    .collect::<String>()
            )
        );

        let mut tampered = encoded.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 1;
        assert!(TrustedContactRecord::from_bytes(&tampered).is_err());
        let mut trailing = encoded;
        trailing.push(0);
        assert!(TrustedContactRecord::from_bytes(&trailing).is_err());

        record.mark_compromised();
        assert_eq!(record.state(), ContactTrustState::Compromised);
    }

    #[test]
    fn mutual_verification_binds_both_peers_and_produces_sas() {
        let (alice, bob) = paired_identities();
        let offer = new_verification_offer(&alice, bob.peer_id(), now()).expect("offer");
        let response = accept_verification_offer(&bob, &offer, now()).expect("response");
        let summary = verify_verification_response(&offer, &response, now()).expect("summary");
        assert_eq!(summary.peer, bob.peer_id());
        assert_eq!(summary.sas.len(), VERIFICATION_SAS_LEN);
        assert!(sas_matches(&summary.sas, &summary.sas.to_lowercase()));

        let offer_text = encode_verification_offer(&offer).expect("offer text");
        let response_text = encode_verification_response(&response).expect("response text");
        let decoded_offer = decode_verification_offer(&offer_text).expect("decode offer");
        let decoded_response =
            decode_verification_response(&response_text).expect("decode response");
        assert_eq!(decoded_offer, offer);
        assert_eq!(decoded_response, response);
    }

    #[test]
    fn wrong_responder_and_replayed_response_are_rejected() {
        let (alice, bob) = paired_identities();
        let third = Identity::generate().expect("third");
        let offer = new_verification_offer(&alice, bob.peer_id(), now()).expect("offer");
        let response = accept_verification_offer(&bob, &offer, now()).expect("response");

        assert!(accept_verification_offer(&third, &offer, now()).is_err());
        let mut wrong = response.clone();
        wrong.initiator = third.peer_id();
        assert!(verify_verification_response(&offer, &wrong, now()).is_err());

        let stale_offer =
            new_verification_offer(&alice, bob.peer_id(), now() - 10_000).expect("stale offer");
        assert!(accept_verification_offer(&bob, &stale_offer, now()).is_err());
    }

    #[test]
    fn verified_summary_requires_root_continuity_and_preserves_pin() {
        let (alice, bob) = paired_identities();
        let initial_root = bob.initial_root();
        let offer = new_verification_offer(&alice, bob.peer_id(), now()).expect("offer");
        let response = accept_verification_offer(&bob, &offer, now()).expect("response");
        let summary = verify_verification_response(&offer, &response, now()).expect("summary");
        let mut record = unverified_record(&bob);
        record.trusted_root = initial_root;
        record
            .apply_verified(&summary, now())
            .expect("first verification");
        assert_eq!(record.state(), ContactTrustState::Verified);
        assert_eq!(record.trusted_root(), summary.current_root);
        assert!(record.pinned_pq_application_key().is_some());

        let mut forged = summary.clone();
        forged.current_root = [0xAA; 32];
        assert!(record.apply_verified(&forged, now()).is_err());
        assert!(evaluate_contact_proof(&record, &[], &[], now()).is_err());
    }

    #[test]
    fn a_changed_pq_pin_requires_explicit_reverification() {
        let (alice, bob) = paired_identities();
        let offer = new_verification_offer(&alice, bob.peer_id(), now()).expect("offer");
        let response = accept_verification_offer(&bob, &offer, now()).expect("response");
        let summary = verify_verification_response(&offer, &response, now()).expect("summary");
        let mut record = unverified_record(&bob);
        record.trusted_root = bob.initial_root();
        record
            .apply_verified(&summary, now())
            .expect("first verification");
        let original_pin = record
            .pinned_pq_application_key()
            .expect("pinned application key")
            .to_vec();

        let mut changed_summary = summary.clone();
        changed_summary.pq_application_key[0] ^= 0x01;
        assert!(
            record.apply_verified(&changed_summary, now()).is_err(),
            "a different certified key must not silently replace a pin"
        );
        assert_eq!(
            record
                .pinned_pq_application_key()
                .expect("unchanged pin")
                .to_vec(),
            original_pin
        );

        let mut tampered_record = record.clone();
        let mut altered_pin = original_pin;
        altered_pin[1] ^= 0x01;
        tampered_record.pinned_pq_application_key = Some(altered_pin);
        assert!(
            evaluate_contact_proof(&tampered_record, &[], &[], now()).is_err(),
            "a stored pin that disagrees with the certified proof must fail closed"
        );
    }

    #[test]
    fn display_names_reject_control_and_formatting_characters() {
        let (alice, _) = paired_identities();
        for name in [
            "bad\nname".to_owned(),
            "bad\u{202E}name".to_owned(),
            "bad\u{200B}name".to_owned(),
        ] {
            assert!(
                TrustedContactRecord::new_unverified(
                    alice.peer_id(),
                    alice.public_key_bytes(),
                    Some(name),
                )
                .is_err()
            );
        }
    }

    #[test]
    fn sas_comparison_requires_the_fixed_ten_digit_shape() {
        let displayed = "A1B2C-D4E5F";
        assert!(sas_matches(displayed, "a1b2cd4e5f"));
        assert!(sas_matches(displayed, "a1b2c d4e5f"));
        assert!(!sas_matches(displayed, "a1b2cd4e5"));
        assert!(!sas_matches(displayed, "a1b2cd4e5f0"));
        assert!(!sas_matches(displayed, "a1b2cd4e5g"));
    }

    #[test]
    fn stale_or_forged_offers_do_not_produce_an_authenticated_summary() {
        let (alice, bob) = paired_identities();
        let current = now();
        let mut stale_offer =
            new_verification_offer(&alice, bob.peer_id(), current).expect("fresh offer");
        stale_offer.issued_at = current - 10_000;
        let stale_signing_bytes = offer_signing_bytes(
            &stale_offer.responder,
            &stale_offer.nonce,
            stale_offer.issued_at,
            &stale_offer.classical_proof,
            &stale_offer.pq_proof,
        );
        stale_offer.signature = alice
            .sign_with_role(IdentityRole::Application, &stale_signing_bytes)
            .expect("stale classical signature");
        stale_offer.pq_signature = alice
            .pq_sign_with_role(IdentityRole::Application, &stale_signing_bytes)
            .expect("stale PQ signature");

        let classical_proof = bob.proof().to_bytes();
        let pq_proof = bob.pq_proof_bytes();
        let nonce = random_nonce().expect("nonce");
        let stale_offer_hash: [u8; 32] =
            Sha256::digest(encode_offer(&stale_offer).expect("encode stale offer")).into();
        let transcript = transcript_bytes(
            &stale_offer_hash,
            &alice.peer_id(),
            &bob.peer_id(),
            &nonce,
            current,
            &classical_proof,
            &pq_proof,
        );
        let stale_response = VerificationResponse {
            initiator: alice.peer_id(),
            responder: bob.peer_id(),
            offer_hash: stale_offer_hash,
            nonce,
            issued_at: current,
            classical_proof,
            pq_proof,
            signature: bob
                .sign_with_role(IdentityRole::Application, &transcript)
                .expect("fresh classical signature"),
            pq_signature: bob
                .pq_sign_with_role(IdentityRole::Application, &transcript)
                .expect("fresh PQ signature"),
        };
        assert!(
            verify_verification_response(&stale_offer, &stale_response, current).is_err(),
            "a signed but stale offer must not be authenticated later"
        );

        let offer = new_verification_offer(&alice, bob.peer_id(), now()).expect("offer");
        let response = accept_verification_offer(&bob, &offer, now()).expect("response");
        let mut forged_offer = offer.clone();
        forged_offer.signature[0] ^= 0x01;
        assert!(
            verify_verification_response(&forged_offer, &response, now()).is_err(),
            "a modified offer signature must not be authenticated"
        );
    }

    #[test]
    fn apply_verified_rejects_a_summary_backed_by_a_different_identity() {
        let (alice, bob) = paired_identities();
        let third = Identity::generate().expect("third");
        let offer = new_verification_offer(&alice, bob.peer_id(), now()).expect("offer");
        let response = accept_verification_offer(&bob, &offer, now()).expect("response");
        let summary = verify_verification_response(&offer, &response, now()).expect("summary");

        let third_offer = new_verification_offer(&alice, third.peer_id(), now()).expect("offer");
        let third_response =
            accept_verification_offer(&third, &third_offer, now()).expect("response");
        let third_summary =
            verify_verification_response(&third_offer, &third_response, now()).expect("summary");

        let mut forged = summary.clone();
        forged.classical_proof = third_summary.classical_proof.clone();
        forged.pq_proof = third_summary.pq_proof.clone();
        forged.current_root = third_summary.current_root;
        forged.pq_application_key = third_summary.pq_application_key.clone();
        let mut record = unverified_record(&bob);
        record.trusted_root = bob.initial_root();
        assert!(
            record.apply_verified(&forged, now()).is_err(),
            "proofs for another PeerId must not promote this contact"
        );
        assert_ne!(record.state(), ContactTrustState::Verified);
    }

    #[test]
    fn signed_root_rotation_is_followed_but_unanchored_change_fails() {
        let (alice, mut bob) = paired_identities();
        let trusted_root = bob.initial_root();
        let next = RootKey::generate();
        let rotation = bob.rotate_root(next, now() + 1).expect("rotation");
        assert!(bob.validate_certificates_at(now() + 1).is_ok());

        let offer = new_verification_offer(&alice, bob.peer_id(), now() + 2).expect("offer");
        let response = accept_verification_offer(&bob, &offer, now() + 2).expect("response");
        let summary = verify_verification_response(&offer, &response, now() + 2).expect("summary");
        let mut record = unverified_record(&bob);
        record.trusted_root = trusted_root;
        record
            .apply_verified(&summary, now() + 2)
            .expect("rotated verification");
        assert_eq!(record.trusted_root(), rotation.next_root());

        record.trusted_root = [0xBB; 32];
        let err = record
            .apply_verified(&summary, now() + 2)
            .expect_err("unanchored root");
        assert!(matches!(
            err,
            IdentityError::VerificationRejected(_) | IdentityError::InvalidRotation(_)
        ));
    }
}
