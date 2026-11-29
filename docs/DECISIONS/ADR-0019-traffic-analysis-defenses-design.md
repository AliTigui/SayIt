# ADR-0019: Traffic-analysis defenses (design only, explicitly not implemented)

Status: **design and measurement plan only; no batching, jitter, padding, or
cover traffic is implemented**. Date: 2026-11-29.

## Current boundary

The application may use embedded Arti Tor with onion-service streams or an
external SOCKS5 policy route. Neither hides timing, direction, volume, or coarse
size from network observers. Managed Tor rejects direct addresses, listeners,
fallback, DNS, and discovery, but that only addresses route leakage; it does not
defeat traffic analysis. No anonymity or traffic-analysis-resistance claim is
made today.

## Required design before implementation

### 1. Batching

- Group outbound messages per MLS conversation into fixed epoch windows with a
  maximum holding delay and a bounded queue.
- Use monotonic scheduler time owned by the library, not inbound peer frames or
  GUI repaint ticks. One due flush per tick, as with the MLS refresh scheduler.
- Never batch across contacts or conversations in a way that changes
  authorization, delivery receipts, or contact trust semantics.
- Bound memory and latency; reject or fail closed when the queue is full rather
  than dropping silently.
- Measure added latency and burst reduction before claiming any benefit.

### 2. Jitter

- Add bounded random delay from a local CSPRNG, independent of message content,
  peer timing, and inbound frames.
- Bounds must be fixed by policy and auditable; no unbounded sleeping and no
  per-peer adaptive timing driven by remote input.
- Jitter must not weaken existing fail-closed route policy or create a second
  transport path.

### 3. Bounded padding

- Pad wire frames to a small set of fixed size classes with a hard overhead cap.
- Padding is transport shaping only; it must not alter MLS plaintext, ciphertext
  authentication, transfer-size checks, or quarantine integrity checks.
- Record the maximum overhead and reject frames that exceed the class set rather
  than emitting a unique size.
- Evaluate interaction with Tor cell packing and onion-stream framing; padding
  inside an encrypted stream is not a substitute for Tor-level circuit padding.

### 4. Measured cover-traffic design

Cover traffic is **not implemented** and must not be enabled based on intuition
alone. A design must first define:

- Adversary: local network/ISP observer, guard, relay, or endpoint; passive only
  vs active; single-session vs long-term linkage.
- Success metric: distributional distance of inter-arrival times and size
  classes, guard-discovery resistance, and false-positive/false-negative
  detection rates under controlled experiments.
- Cost budget: maximum bandwidth overhead, latency overhead, battery/CPU cost,
  and Tor network etiquette limits.
- Failure modes: cover loops through the same guard can aid linkability; bursty
  cover can be distinguished from real traffic; cover traffic cannot hide
  endpoint compromise or real-world meetings.
- Kill switch: explicit opt-in, bounded budget, and immediate disable on
  bandwidth/latency violations or relay overload.

## Measurement plan

1. Controlled loopback/netns experiments with syscall and pcap observation, using
   the existing synthetic harness patterns but never calling them real-Internet
   evidence.
2. Record packet sizes, inter-arrival distributions, burst lengths, and overhead
   for baseline and each shaping candidate.
3. Pre-register thresholds and report negative results; no claim from a single
   trace or a visual plot.
4. Reproduce with independent Arti processes and at least two network profiles.
5. If real-Internet pcap becomes available, treat it as separate evidence with
   its own locality and permission boundary; it is not available today.

## Non-goals and claim boundary

- No claim of anonymity, unlinkability, or resistance to traffic correlation.
- No claim that batching, jitter, bounded padding, or cover traffic exists in the
  product today.
- No cover traffic, no generated dummy MLS messages, no automatic traffic
  shaping, and no network-level firewall or Tor configuration changes in this
  change.

This ADR is a design record only. It authorizes research and test fixtures, not
product behavior.
