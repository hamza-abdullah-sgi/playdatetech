# PlayDateTech Protocol Specification (v1.2.1)

## Protocol Identifiers

All 10 protocol identifiers are exported via `PROTOCOL_IDS` in `src/mesh/types.ts` (and `PUBSUB_PROTOCOL_ID` / `CAPS_PROTOCOL_ID`):

| Layer | Protocol Identifier | Purpose |
|---|---|---|
| Relay Contribution | `/playdate/relay/1.0.0` | Signed DHT relay announcement, PoW reservations & discovery |
| Layer 1: Multi-Hop Mesh | `/playdate/mesh/1.0.0` | Path discovery, authenticated onion routing, padding, chunking, ACKs & store-and-forward |
| Mesh Pub/Sub Overlay | `/playdate/pubsub/1.0.0` | Signed topic broadcasts with bounded TTL & 60s dedupe (`TopicMesh`) |
| Capability Negotiation | `/playdate/caps/1.0.0` | Signed SemVer version & cipher/feature handshake |
| Layer 2: Distributed Naming | `/playdate/naming/1.0.0` | `.playdate` self-certifying DHT naming, transfer, revocation & gossip |
| Layer 3: Topology | `/playdate/topology/1.0.0` | Fresh monotonic signed neighborhood announcements & bounded graph |
| Layer 4: Congestion Control | `/playdate/congestion/1.0.0` | Per-device load limits, monotonic backpressure & max-flow eclipse check |
| Layer 5: Mesh Security | `/playdate/trust/1.0.0` | Routing trust scores, permanent route-poisoning bans & DID Proof-of-Work |
| Layer 6: Gateway Protocol | `/playdate/gateway/1.0.0` | Voluntary internet bridge, SSRF-hardened HTTP policy & signed content cache |
| Layer 7: Physical & TCP Links | `/playdate/transport/1.0.0` | Transport negotiation, software bus, live TCP link (`TcpMeshPeer`) & radio adapters |

---

## Core Primitives

1. **Identity (`did:key`):** Ed25519 public key prefixed with multicodec `0xed01`, base58btc-encoded (`did:key:z...`). X25519 encryption keys are derived deterministically via RFC 7748 birational map rejecting degenerate/low-order points; `importIdentity()` verifies full Ed25519/X25519 keypair consistency; compromised keys support domain-separated dual-signed rotation proofs (`createKeyRotationProof`).
2. **Double-Ratchet Forward & Post-Compromise Encryption (`v1.2.1`):** TweetNaCl `XSalsa20-Poly1305` authenticated encryption with RFC 7748 Section 6.1 contributory X25519 validation (`safeX25519Before`). `ForwardSecretSession` implements a Signal-style Double Ratchet combining HMAC-SHA256 directional chain advancement with ephemeral X25519 Diffie-Hellman root key ratcheting on every peer turn and periodically (`DEFAULT_DH_RATCHET_INTERVAL = 20`), binding the full canonical packet header into each per-message AEAD key, serializing `prevSendChainLen`, and bounding `skippedKeys` globally.
3. **Group Channels (`v1.1`):** `GroupCharter` seals a 32-byte `secretbox` epoch key individually per member DID via ephemeral X25519 sealed boxes and signs membership lists with `adminDID`. `rotateGroupCharter()` increments `epoch` and replaces the shared key to exclude removed DIDs.
4. **CRDT Sync & Extensions (`v1.2.1`):** Deterministic LWW-Map (`CRDTSyncDoc` with pure Lamport `clock -> actorDID` tie-breaking immune to wall-clock skew, `diffSince()` 2-party deltas, and `getVersionVector()`/`diffSinceVector()` N-replica delta sync), canonical-JSON OR-Set (`CRDTSet`), validated PN-Counter (`CRDTCounter`), and locale-independent causal ordered sequence (`CRDTList`).
5. **Social Recovery (`v1.2.1`):** `GF(256)` Shamir secret splitting (`splitSecretShamir` / `combineSharesShamir`) and guardian-sealed DID bundles (`createSocialRecoveryBundle`) with signed SHA-512 per-share commitments (`verifyGuardianShare`) to detect dishonest guardians.
6. **Uniform Padding (`v1.2`):** Fixed-bucket framing `[256, 1024, 4096, 16384, 49152]` (`padToBucket` / `unpadFromBucket`) masking ciphertext sizes from relay observers.
7. **Local Storage & Audit Log (`v1.2.1`):** AES-256-GCM at rest with key-bound AAD (`pdt-vault-v1:<key>`), PBKDF2-SHA256 (`100,000` default iterations persisted with random 16-byte salt), mutex-serialized `FileStorageBackend` (`0o600` atomic temp-file writes), transaction-complete `IndexedDBStorageBackend`, `MemoryStorageBackend`, and serialized SHA-256 hash-chained DID-signed `TamperEvidentAuditLog`.
8. **Verifiable Credentials, Selective Disclosure, VPs & Revocation (`v1.2.1`):** Custom canonical-JSON W3C VC v1 profile (`Ed25519Signature2020`, signing both claims and `proofOptions`) verified offline; salted SHA-256 claim commitments (`issueSelectiveCredential`, `deriveDisclosedCredential`); challenge- and domain-bound `VerifiablePresentation`; issuer-signed `NumericPredicateAttestation`; and composite-keyed `(issuer, credentialId)` `RevocationRegistry` immune to cross-issuer overwrite attacks.

---

## Relay Contribution Layer (`/playdate/relay/1.0.0`)

- **Capability Detection:** Runs in `server` mode only when plugged in (`battery.charging !== false`), publicly reachable (configurable ICE/STUN heuristic rejecting private IPs, or injected AutoNAT dial-back probe), and not opted out (`relay_opt_out !== "true"`). Otherwise runs in `client` mode.
- **Default Server Limits & Enforcement:** `maxConnections: 50`, `maxReservations: 25`, `durationLimit: 120000` ms (2 min), `dataLimit: 32768` bytes (32 KB). When `requireSignedReservations: true`, `acceptConnection()` requires an active PoW-backed reservation; negative transfer counts are rejected.
- **Discovery Cache:** 5 minutes; verifies signed `RelayAnnouncement` records (`signRelayAnnouncement` / `verifyRelayAnnouncement`), always probes latency locally (`measureLatency`), and excludes blacklisted DIDs.
- **Architecture Note:** `src/relay/` provides the pure-TypeScript protocol policy, reservation, discovery, and failover layer; live cross-NAT packet forwarding requires attaching a concrete transport/libp2p relay backend.

---

## Multi-Hop Mesh Relay (`/playdate/mesh/1.0.0`)

- **Authenticated Onion Routing:** Innermost layer is encrypted for the final recipient and **Ed25519-signed by the sender** (`{ domain: "pdt-onion-final-v2", senderDID, recipientDID, messageId, reversePath, payloadHash }`). Intermediate hops use compact binary framing (`~117 B/hop` linear overhead, zero base64 blowup) containing only `{ nextHop, inner }`. Outer routing envelopes seal metadata (`senderId: "onion-sealed"`, `recipientId: "onion-sealed"`, `hopPath: []`) and rotate a fresh per-hop `messageId` on each hop.
- **Path Discovery TTL & Reverse Routing:** Bounded `TTL = 7` (`maxTtl` signed in request core), timestamp freshness aligned with 60-second `requestId` dedupe cache, 5-minute path cache, shortest-hop / lowest-latency selection, and **hop-by-hop reverse-routed `PathDiscoveryResponse`** along `pathSoFar` (supports arbitrary 4+ hop real TCP/radio meshes).
- **Envelope Validation:** Rejects `ttl <= 0 || ttl > 16`, `payloadSize !== payload.length`, invalid Ed25519 signatures (over full payload SHA-512 hash), timestamps older than `replayWindowMs` (`60s` default) or `> 5m` in the future, excluded signers, and duplicate `messageId` within 60 seconds.
- **Store-and-Forward & Epidemic Carry (`v1.2.1`):** Max `100` messages (FIFO eviction), max `65,536` bytes per single frame, `24h` TTL, exponential backoff (`30s` base up to `10m` max). Opt-in `epidemicFallback` enforces `isPeerAllowed`/PoW, `LoadManager`, and `ttl <= 10`, retaining queued messages if no neighbor accepts handoff.
- **Large Payload Chunking & Hop-by-Hop Signed ACKs (`v1.2.1`):** Payloads exceeding `64 KB` split into `<= 48 KB` chunks framed with `__PDT_CHUNK_V1__:` (`PayloadChunkPacket`, max 1,024 chunks, bounded pending transfers) and verified via `fullSha256` in `ChunkReassembler`; recipients emit Ed25519-signed `DeliveryConfirmation` receipts reverse-routed hop-by-hop back to the sender, where `receiveAck()` verifies `confirmation.recipientDID` against the original intended recipient.

---

## Full Mesh Layers 2–7

- **Layer 2 (`.playdate` Naming):** Self-certifying valid-label records signed by owner DID. Conflicts resolve deterministically to the oldest valid registration (ASCII code-point DID tie-break); active owners may renew, `transferName()` (validating `newOwnerDID` & TTL while preserving signature verifiability), or `revokeName()` (tombstone TTL covers full remaining registration expiry so revoked names cannot resurrect). `GossipNamingDHT` anchors fresh records before older competing records to block backdate hijacks.
- **Layer 3 (Topology):** Enforces fresh monotonic `NeighborhoodAnnouncement` timestamps, marks nodes unseen for `10m` unreachable, evicts at `60m` (scrubbing inbound edges), and uses bounded BFS (`maxPaths = 64`) to prevent DFS blowups.
- **Layer 4 (Congestion):** `LoadManager` default limits: `10` forwards/sec, `100 KB/sec`, queue depth `50` (`PlayDateNode` configures `50/s`, `1 MB/s` by default for multi-chunk transfers and accepts custom `loadLimits`). Signed monotonic `BackpressureSignal` emitted at `>= 80%` load; `AdaptiveRouter` routes around congested/untrusted nodes.
- **Layer 5 (Security):** Trust scores `0–100` (default `50`; preferred `>= 80`, acceptable `>= 40`, excluded `<= 10`). Route poisoning permanently bans (`score = 0`, `poisoned = true`). Sybil defense requires `sha256(did + nonce)` with `4` leading hex zeros (`1..16` validated). Eclipse resistance runs exact vertex-split Edmonds-Karp max-flow over trusted reachable nodes for `>= 3` internally node-disjoint paths.
- **Layer 6 (Gateway):** Voluntary internet-connected nodes announce fresh signed capabilities sorted by bandwidth. `InternetBridge` maintains bounded TTL-expiring DID-signed cached responses; `FetchInternetForwarder` enforces HTTP/HTTPS schemes, private/loopback/metadata IP SSRF blocking, `redirect: 'error'`, optional origin allowlists, `AbortController` timeouts (`10s`), and streaming response byte caps (`512 KB`).
- **Layer 7 (Transport Selection & Live TCP):**
  1. **WiFi Direct** (`~200m`, `~250 Mbps`) — or configurable `BroadcastChannelTransport` local bus — if reachable and message `> 10 KB`
  2. **Bluetooth 5** (`~100m`, `~2 Mbps`) if reachable and message `<= 10 KB` (or WiFi Direct unavailable)
  3. **WebRTC** (global) if internet available and recipient not locally reachable
  4. **LoRa** (`~15km`, `~50 Kbps`) if available and not reachable via WiFi/Bluetooth
  5. **Multi-hop mesh routing** fallback (and `TcpMeshPeer` live `node:net` mutual-auth challenge-response TCP link with serialized frame queue, handshake timeout, and connection caps)
