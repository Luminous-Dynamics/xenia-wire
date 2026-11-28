# Draft-05 research: authenticated opaque key-phase selector

Status: design research; no wire implementation yet.
Related issue: [xenia-wire #123](https://github.com/Luminous-Dynamics/xenia-wire/issues/123).

## 1. Executive decision

Do **not** copy QUIC's one-bit Key Phase toggle directly into Xenia V1. QUIC couples that bit to authenticated packet numbers, key-update acknowledgments, and a carefully specified two/three-key receive state. Xenia uses generic sealed messages, its 32-bit sequence resets on rekey, messages can arrive over several transports, and lanes may rekey independently. A one-bit phase repeats every second rekey and cannot by itself distinguish an old delayed message from two generations ago from one in the current phase.

The leading draft-05 candidate is a **128-bit opaque Key Phase ID (KPID)**:

```text
KPID[16] || nonce[12] || ciphertext || tag[16]
```

KPID is an identifier, not a key, nonce, authorization token, or freshness proof. It is a deterministic pseudonymous label for one effective traffic-key generation in one authenticated session/lane/direction domain. The receiver uses it to select one candidate key; AEAD authentication still determines whether the envelope is valid.

**Do not implement this in the draft-04 branch.** This is a separately versioned framing/profile study. Draft-04's bounded key scan remains interim until draft-05 framing, negotiation, direction separation and conformance are approved together.

## 2. Why this matters

Draft-04 retains every previous generation still inside its grace window. This preserves delayed/reordered envelopes, but the receiver tries the current key and then each retained previous key. With N previous generations, an invalid/unknown envelope can induce up to N+1 AEAD-open attempts. The interim 256-entry limit bounds work but does not make it constant.

The read-only consent fingerprint verifier also compares all retained generations to avoid a match-position timing distinguisher. A selector should reduce expensive key trials without weakening the declared timing policy.

RFC 9001 §6's one-bit phase is not a drop-in. QUIC uses packet-number ordering and update-confirmation rules to distinguish previous and next keys that may share a phase bit. It also discusses timing-side-channel resistance for failed key-phase processing. Xenia needs equivalent ordering/confirmation semantics rather than copying the header bit alone.

## 3. Candidate KPID derivation

Candidate construction:

1. Derive the effective traffic AEAD key as specified by the negotiated protection profile.
2. Construct a canonical fixed-width context: protocol profile/version, authenticated session-binding digest, logical lane ID and canonical direction ID.
3. Derive a separate selector key using BLAKE3 derive-key context `xenia-wire/key-phase-selector-key/v1`.
4. Compute a domain-separated keyed BLAKE3 digest over that context and truncate to 16 bytes.

Pseudocode only (not normative):

```text
selector_key = BLAKE3_DERIVE_KEY(
    "xenia-wire/key-phase-selector-key/v1",
    effective_traffic_key
)

KPID = first_16_bytes(
    BLAKE3_KEYED_HASH(
        selector_key,
        "XENIA-KPID-V1\\0" || profile_id || session_binding ||
        lane_id || direction_id
    )
)
```

Finalize exact canonical encodings and KDF API in the protocol specification and cross-language vectors. Never hash ambiguous concatenations; use fixed-width fields or length-prefix every variable-width field.

KPID MUST derive from the **effective generation key**, not just the installed base key. Historical base-key reactivation must therefore produce a new KPID. KPID MUST be session-scoped and domain-separated from nonce, consent fingerprint and traffic-key derivations.

### Collision analysis

Assuming uniform 128-bit outputs and 256 simultaneously retained generations, the within-session birthday-bound collision probability is approximately 32,640 / 2^128, or about 2^-113. This is an assumption, not a cryptographic proof. The receiver MUST still check collisions at key installation and fail before mutating active-key or nonce state. Never overwrite an existing map entry.

A 64-bit selector would have about 2^-49 collision probability at 256 generations; that is not an acceptable default. A 96-bit selector is around 2^-81. The recommended 128-bit selector adds 16 bytes to every envelope, trading four additional bytes over 96 bits for a stronger collision margin and easier long-term review.

## 4. Envelope authentication and receiver selection

Candidate framing:

```text
KPID[16] || nonce[12] || ciphertext_and_tag
```

KPID MUST be included in AEAD associated data (AAD), together with a fixed profile/domain marker. The nonce and all public header fields that influence interpretation MUST also be authenticated as AAD. Draft-05 must specify exact byte ordering and AAD construction.

Receiver flow:

1. Parse fixed-length KPID and nonce; malformed framing fails generically.
2. Look up KPID in the session/lane/direction key index.
3. Missing or expired KPID is a candidate failure, not a reason to try every retained key.
4. Perform exactly one AEAD open using either the selected candidate key or a per-session dummy key for unknown/expired KPID. The dummy-key path keeps the expensive cryptographic work present; timing still needs measurement and side-channel review.
5. Authenticate KPID, nonce and profile marker as AAD.
6. Only after AEAD success, check the replay window associated with that generation.
7. Update replay and receive-key state only after all checks pass.

The receiver MUST NOT fall back to draft-04 trial-decryption after a draft-05 KPID miss. That would reintroduce variable key trials and a downgrade oracle.

A hash map provides expected O(1) selection but is not automatically constant-time. Specify whether selector membership is public metadata, whether dummy-key AEAD is sufficient, and how remote-observable timing is tested. Do not claim constant-time solely because one AEAD call is made.

## 5. Grace, reordering and update agreement

Each KPID maps to one immutable generation record:

```text
{ KPID, effective_key, replay_epoch, installed_at, expires_at, state }
```

A record is selectable only while current or within its own grace deadline. Delayed messages for any unexpired KPID must continue to authenticate. Expired KPID must be rejected even if no maintenance tick ran.

A key update MUST NOT silently evict an unexpired key. At the configured capacity, rekey fails closed and requires recovery/re-establishment. KPID collisions and capacity exhaustion are preflighted before mutating any multi-lane session.

The selector does not solve update agreement. Both peers still need authenticated key establishment, a shared generation schedule, loss/reconnect behavior, and rules for discarding old keys. Study QUIC's requirement to receive an acknowledgment under the current phase before another update, while recognizing Xenia's generic transports may not have packet ACKs. A lane-specific authenticated confirmation or an independently known ordered control channel may be needed. Do not invent a universal ACK if the transport does not deliver one.

## 6. Lanes and direction separation

Selector context must include canonical lane and direction IDs so the same effective key material cannot map into one selector namespace across input/video/audio/telemetry/file-control lanes.

However, KPID domain separation is **not** traffic-key separation. It does not repair cross-direction or cross-lane AEAD key reuse. V2 directional traffic-key/static-IV work in [#78](https://github.com/Luminous-Dynamics/xenia-wire/issues/78) remains a prerequisite to any claim that bidirectional nonce domains are structurally separated. The nonce uniqueness proof in [#75](https://github.com/Luminous-Dynamics/xenia-wire/issues/75) remains authoritative.

Decide whether four Xenia lanes share one KPID map or use separate maps. Prefer per-lane map/index state if rekey schedules can differ. If four-lane rekey is atomic, all KPID generation/collision/capacity preflights must pass before any lane commits.

## 7. Privacy and side channels

A clear monotonically increasing generation reveals rekey count and cadence. A one-bit phase reveals parity but repeats and needs external ordering/confirmation. An opaque KPID hides the numeric generation, but a passive observer can still see a new random-looking value at rekey and link messages using that value within the same session/lane context.

KPID MUST NOT be reused across unrelated sessions. It SHOULD be scoped to authenticated session binding and lane/direction. It does not hide the fact or timing of rekeys.

The receiver should return the same externally visible failure behavior for malformed, unknown, expired, bad-AEAD and replayed envelopes. Make one AEAD attempt on known and unknown KPID paths and measure selector lookup timing. Security review must decide whether KPID membership is public or whether a constant-time fixed-table selector is needed.

## 8. Compatibility and downgrade resistance

Draft-05 requires explicit authenticated profile negotiation before data-plane use. The negotiated profile ID and selector format must be covered by the handshake transcript or equivalent authenticated session binding.

- Draft-04 peers MUST NOT interpret draft-05 KPID envelopes.
- Draft-05 peers MUST NOT try draft-04 decryption after a KPID miss.
- Profile ID MUST be part of authenticated KPID/AAD context.
- Unknown profiles, downgrade attempts and mixed-lane profile states fail closed.
- Selector/header changes are wire-breaking; update golden vectors and compatibility matrix.

## 9. Benchmarks and qualification

The paired preregistration is `benchmarks/key-phase-selector-v0.1.json`. Compare draft-04 scan lookup and candidate selector on the same CPU, compiler, toolchain and payload corpus.

Lookup depths: 0, 1, 4, 16, 32, 64, 128 and 256 previous generations. Cases: current-key, newest-previous, oldest-previous, unknown, expired, corrupted-tag and malformed header. Payloads: 64 B, 1 KiB, 4 KiB, 64 KiB.

Report p50/p95/p99/p999 open latency, AEAD attempts/message, CPU cycles, allocations, memory/generation, index lookup, KPID collision/install cost, rekey preflight latency, envelope bytes, unknown-selector timing distribution and in-flight acceptance/replay rejection under identical reorder/grace traces.

Correctness targets:
- exactly one AEAD attempt for a recognized KPID;
- one dummy-key AEAD attempt for unknown/expired KPID (subject to review);
- zero fallback scans;
- zero accepted KPID collisions;
- zero expired generations accepted;
- zero live generations evicted;
- zero replay-window aliasing across KPID/generation/lane/direction;
- zero downgrade/fallback acceptance.

Provisional performance target: p99 key-selection + AEAD verification within 5% of one-key draft-04 open on the same runner, independent of retained-key count. This target is not a result; publish raw samples and confidence intervals before comparison. Report the fixed 16-byte envelope overhead separately.

No SOTA claim until the candidate beats draft-04 on matched semantics and is independently reproduced. Compare QUIC only on shared key-update mechanisms, not as a full product benchmark.

## 10. Standards comparison

- **QUIC RFC 9001 §6**: reference for key-phase signalling, packet-number ordering, update confirmation, delayed previous keys and timing-side-channel guidance. Its one-bit phase depends on packet-number semantics and QUIC ACK discipline; do not copy it without equivalent Xenia contracts.
- **TLS 1.3 RFC 8446 §§4.6.3 and 7.2**: reference for explicit KeyUpdate and traffic-secret generation. TLS peers update directions independently, unlike QUIC's coupled update behavior.
- **Xenia**: generic sealed messages, separate lanes and no universal transport ACK. KPID is a lookup optimization, not authorization, effect idempotency, freshness or direction separation.

References:
- RFC 9001: https://www.rfc-editor.org/rfc/rfc9001.html
- RFC 8446: https://www.rfc-editor.org/rfc/rfc8446.html

## 11. Explicit exclusions

This proposal does not claim a proof of ChaCha20-Poly1305 or BLAKE3 security; restart/snapshot rollback resistance; session-clone resistance; cross-direction nonce uniqueness; authenticated remote application observation; exactly-once external effects; or performance superiority before measurement. Those remain in existing security and effect-owner workstreams.
