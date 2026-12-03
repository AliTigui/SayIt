fn signature_len_for_version(version: u16) -> usize {
    if version == SETUP_VERSION {
        PQ_SIGNATURE_BYTES
    } else {
        LEGACY_SIGNATURE_LEN
    }
}

fn expect_empty(payload: &[u8]) -> Result<(), ChatError> {
    if payload.is_empty() {
        Ok(())
    } else {
        Err(ChatError::InvalidSetup("unexpected setup payload"))
    }
}

fn expect_payload(payload: &[u8]) -> Result<(), ChatError> {
    if payload.is_empty() {
        Err(ChatError::InvalidSetup("missing setup payload"))
    } else {
        Ok(())
    }
}

fn parse_ack(payload: &[u8], reason: &'static str) -> Result<bool, ChatError> {
    if payload.len() != 1 || payload[0] > 1 {
        Err(ChatError::InvalidSetup(reason))
    } else {
        Ok(payload[0] == 1)
    }
}

fn group_commit_payload(
    operation: GroupOperation,
    target: Option<&PeerId>,
    commit: &[u8],
) -> Result<Vec<u8>, ChatError> {
    if commit.is_empty() {
        return Err(ChatError::InvalidSetup("missing MLS commit"));
    }
    let mut payload = Vec::with_capacity(commit.len() + 64);
    payload.push(operation.code());
    match target {
        Some(peer) => {
            payload.push(1);
            put_bytes(&mut payload, &peer.to_bytes())?;
        }
        None => payload.push(0),
    }
    payload.extend_from_slice(commit);
    Ok(payload)
}

fn parse_group_commit_payload(
    payload: &[u8],
) -> Result<(GroupOperation, Option<PeerId>, Vec<u8>), ChatError> {
    let mut reader = Reader::new(payload);
    let operation = GroupOperation::from_code(reader.u8()?)
        .ok_or(ChatError::InvalidSetup("unknown group operation"))?;
    let target_present = reader.u8()?;
    if target_present > 1 {
        return Err(ChatError::InvalidSetup("invalid group commit target flag"));
    }
    let target = if target_present == 1 {
        let bytes = reader.var(MAX_PEER_ID_BYTES)?;
        Some(
            PeerId::from_bytes(&bytes)
                .map_err(|_| ChatError::InvalidSetup("invalid group commit target"))?,
        )
    } else {
        None
    };
    let commit = reader.rest(MAX_SETUP_PAYLOAD_BYTES)?;
    if commit.is_empty() {
        return Err(ChatError::InvalidSetup("missing MLS commit"));
    }
    reader.finish()?;
    Ok((operation, target, commit.to_vec()))
}

fn put_bytes(out: &mut Vec<u8>, bytes: &[u8]) -> Result<(), ChatError> {
    let len =
        u32::try_from(bytes.len()).map_err(|_| ChatError::InvalidSetup("length field overflow"))?;
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(bytes);
    Ok(())
}

fn channel_payload(channel_id: &[u8; 16], inner: Vec<u8>) -> Vec<u8> {
    let mut payload = Vec::with_capacity(channel_id.len() + inner.len());
    payload.extend_from_slice(channel_id);
    payload.extend_from_slice(&inner);
    payload
}

fn split_channel_payload(payload: &[u8]) -> Result<([u8; 16], &[u8]), ChatError> {
    if payload.len() < 16 {
        return Err(ChatError::InvalidSetup(
            "channel setup frame is missing its channel id",
        ));
    }
    let channel_id = payload[..16]
        .try_into()
        .map_err(|_| ChatError::InvalidSetup("invalid channel id"))?;
    Ok((channel_id, &payload[16..]))
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

struct Reader<'a> {
    bytes: &'a [u8],
    position: usize,
}

impl<'a> Reader<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, position: 0 }
    }

    fn take(&mut self, len: usize) -> Result<&'a [u8], ChatError> {
        let end = self
            .position
            .checked_add(len)
            .ok_or(ChatError::InvalidSetup("length overflow"))?;
        let slice = self
            .bytes
            .get(self.position..end)
            .ok_or(ChatError::InvalidSetup("truncated frame"))?;
        self.position = end;
        Ok(slice)
    }

    fn u8(&mut self) -> Result<u8, ChatError> {
        Ok(self.take(1)?[0])
    }

    fn u16(&mut self) -> Result<u16, ChatError> {
        let bytes: [u8; 2] = self
            .take(2)?
            .try_into()
            .map_err(|_| ChatError::InvalidSetup("truncated frame"))?;
        Ok(u16::from_le_bytes(bytes))
    }

    fn u32(&mut self) -> Result<u32, ChatError> {
        let bytes: [u8; 4] = self
            .take(4)?
            .try_into()
            .map_err(|_| ChatError::InvalidSetup("truncated frame"))?;
        Ok(u32::from_le_bytes(bytes))
    }

    fn fixed<const N: usize>(&mut self) -> Result<[u8; N], ChatError> {
        self.take(N)?
            .try_into()
            .map_err(|_| ChatError::InvalidSetup("truncated frame"))
    }

    fn var(&mut self, max: usize) -> Result<Vec<u8>, ChatError> {
        let len = self.u32()? as usize;
        if len > max {
            return Err(ChatError::InvalidSetup("field is too large"));
        }
        Ok(self.take(len)?.to_vec())
    }

    fn rest(&mut self, max: usize) -> Result<&'a [u8], ChatError> {
        let remaining = self.bytes.len().saturating_sub(self.position);
        if remaining > max {
            return Err(ChatError::InvalidSetup("field is too large"));
        }
        self.take(remaining)
    }

    fn finish(self) -> Result<(), ChatError> {
        if self.position == self.bytes.len() {
            Ok(())
        } else {
            Err(ChatError::InvalidSetup("trailing bytes in frame"))
        }
    }
}
