# Metadata visibility and v4 route review

- Date: 2026-11-28
- Scope: local source review of `P2P4` application frames and configured routes.
- Evidence boundary: local source and tests only. No packet capture, real Tor,
  two-machine observation, CI, or external privacy audit.

## What is outside the encrypted payload

`EnvelopeV4` in `crates/messaging/src/envelope.rs` serializes only:

| Field | Visibility | Source-backed property |
| --- | --- | --- |
| Protocol/version (`P2P4`, `4`) | Clear | Fixed constants; codec rejects other values. |
| `route_tag` (32 bytes) | Clear | Generated fresh per frame by `with_random_header()`; not a group or conversation identifier. |
| `nonce` (16 bytes) | Clear | Fresh per frame; used with a locally derived body key. |
| `body_len` and body length | Clear/coarse | Body is MLS ciphertext wrapped by authenticated encryption; application plaintext is padded to fixed buckets before MLS encryption. |
| `body` | Clear bytes, encrypted content | MLS ciphertext wrapped with a key exported from the current group state; random tag is bound into AAD. |
| `mac` (32 bytes) | Clear | Keyed by a purpose-separated exporter value from the candidate MLS group; verifies route before decryption. |

The outer frame does not encode a PeerId, conversation ID, channel ID, message
ID, sender identity, display name, or group epoch. Those values remain inside
the MLS-authenticated inner frame. There is no stable tag to correlate across
frames; the MAC is computed over the random tag and the wrapped body under the
current group's exporter key (`crates/groups/src/lib.rs`, `verify_v4_route`,
`compose_v4`, `receive_v4`).

This is a linkability reduction, not metadata confidentiality. Size, direction,
timing, volume, transport peer, and connection pattern remain observable.

## Route selection and fail-closed review

`MessengerController::receive_message` offers every current parent group and
derived channel group the same frame. A group is a candidate only when its
exporter-keyed MAC verifies. The controller then fails closed when no group or
more than one group verifies:

- `UnknownMessageRoute` when no local group authenticated the MAC.
- `AmbiguousMessageRoute` when more than one local group authenticated it.
- `NotGroupMember` / `NotChannelMember` before accepting a candidate route.
- MLS decryption, inner sender binding, conversation binding, and replay checks
  still run after route selection.

Local adversarial tests added for this review:

- `envelope::tests::v4_malformed_headers_are_rejected_before_body_allocation`:
  bad magic, bad version, zero/huge declared body length, and oversized input.
- `controller::tests::v4_receive_gate_rejects_malformed_wrong_mac_and_cross_conversation_frames`:
  truncated header, MAC substitution, and a valid frame from another
  conversation cannot create a message.
- `controller::tests::two_groups_authenticating_one_v4_mac_are_ambiguous_and_fail_closed`:
  two locally restored group states that authenticate the same MAC produce an
  ambiguity error rather than a guessed route.

## Visibility by observer

| Observer | What can be observed from current code/configuration | What is not established |
| --- | --- | --- |
| Direct peer | Source IP/port, connection timing, direction, request sizes, v4 outer fields, and classical transport identity. | No application plaintext, group ID, channel ID, or stable v4 tag from the outer frame. |
| User-configured relay | Source IP and PeerId, relay reservation/circuit events, timing, direction, and coarse sizes; relayed file transfer is refused. | Relay is not trusted with application keys; relay use is not anonymity. |
| External SOCKS5 operator | Destination handed to the proxy, timing, direction, volume, and encrypted stream sizes. DNS names are passed to the proxy for `/dns4`/`/dns6` targets, not resolved locally. | Tor identity, non-logging behavior, reachability, and anonymity are not established. `ExternalSocks5` is the fail-closed default and `TorRequired` is only a legacy alias. |
| Tor guard / onion service | No managed Tor or onion service exists in this build; `ManagedTor` is reserved and rejected by validation (ADR-0015). | No guard, rendezvous, onion-address, bootstrap, or packet-level evidence exists. |
| Network observer / ISP | Destination address or proxy address, timing, direction, volume, coarse body buckets, and connection lifetime. | No stable v4 route tag; no plaintext or application identifiers from the outer frame. |
| Local endpoint / compromised OS | Decrypted memory, vault files, UI state, and any local observation. | Not protected by transport or MLS hardening; out of scope for network metadata controls. |

## Traffic-shaping options reviewed

- **Batching:** not implemented. It would delay delivery and adds no verified
  privacy benefit without a flow model and measurements.
- **Randomized scheduling:** not implemented. Timer jitter alone can be
  removed by an observer with a long sample and would affect UX/latency.
- **Idle padding:** not implemented. It creates traffic while idle and would
  need bounded, measured policies before any claim.
- **Cover traffic:** not implemented. It adds load and network-visible bytes;
  no mandatory or default cover traffic is introduced.
- **Fixed-bucket MLS padding:** already present and retained. It coarsens
  application plaintext length before MLS encryption but does not hide the
  coarse bucket, timing, direction, or volume.

## Claim boundary

The v4 design removes stable tag linkability and fails closed on malformed,
unauthenticated, and ambiguous routes. It does **not** provide full metadata
confidentiality, traffic-analysis resistance, unlinkability, IP anonymity, Tor
verification, cover traffic, or protection against a compromised endpoint.
Relays, proxies, direct peers, and network observers still see metadata listed
above.
