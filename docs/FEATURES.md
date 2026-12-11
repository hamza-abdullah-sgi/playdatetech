# PlayDateTech — Complete Feature List (`@playdatetech/core` v1.2.1)

**PlayDateTech** is a standalone, zero-server decentralized trust and full mesh protocol SDK and CLI (`C:\Users\teach\Projects\PlayDateTech`). Every feature below is implemented in strict TypeScript ESM (`dist/index.js` + `dist/cli.js`) with zero external backend required.

---

## 1. Cryptographic Identity, Recovery & Local Custody (`src/primitives/`)

- **Self-Sovereign W3C Identities (`identity.ts`):**
  - On-device Ed25519 signing keypairs encoded as W3C `did:key` (`0xed01` multicodec + `base58btc`)
  - Deterministic Curve25519 (X25519) key derivation via RFC 7748 birational mapping with degenerate/low-order point rejection (`safeX25519Before`)
  - Deterministic 32-byte seed creation (`createIdentity(seed32)`) and full-consistency `exportIdentity()` / `importIdentity()`
  - Domain-separated dual-signed key rotation proofs (`createKeyRotationProof()`, `verifyKeyRotationProof()`) rejecting self-rotation
- **M-of-N Social Key Recovery (`socialRecovery.ts`):**
  - Finite field `GF(256)` Shamir secret sharing (`splitSecretShamir()`, `combineSharesShamir()`)
  - Guardian-sealed recovery bundles (`createSocialRecoveryBundle()`, `unwrapGuardianShare()`, `verifyGuardianShare()`, `recoverIdentityFromShares()`) with signed SHA-512 per-share commitments to detect and filter dishonest guardians
- **Encrypted Storage at Rest (`encryptedStorage.ts`, `storageBackends.ts`):**
  - `PBKDF2-SHA256` (`100,000` default iterations persisted with random 16-byte salt) + `AES-256-GCM` (random 12-byte IV + key-bound AAD preventing ciphertext relocation)
  - Pluggable `StorageBackend`: `MemoryStorageBackend`, mutex-serialized Node `FileStorageBackend` (`0o600` atomic temp-file writes + corrupt backups), and transaction-complete browser `IndexedDBStorageBackend`
- **Tamper-Evident Audit Log (`auditLog.ts`):**
  - Concurrency-serialized append-only SHA-256 hash chain (64-zero genesis) signed per entry with Ed25519 and deep-cloned `details`
  - Full chain verification (`verifyChain()`) and signature/hash-checked restore (`exportEntries()`, `importEntries()`)

---

## 2. E2E Encryption, Double Ratchet & Group Channels (`src/primitives/`)

- **Pairwise E2E & Sealed Boxes (`encryption.ts`):**
  - TweetNaCl `XSalsa20-Poly1305` authenticated encryption (`encryptBytes()`, `decryptBytes()`, `encryptTextForDID()`, `decryptTextFromDID()`) with RFC 7748 low-order X25519 rejection
  - Sender-anonymous ephemeral X25519 sealed boxes (`sealBox()`, `openSealedBox()`)
  - JSON-round-trip-safe canonical sorted-key JSON serialization (`canonicalJson()`, omitting `undefined` properties) and detached Ed25519 signatures (`signBytes()`, `signObject()`, `verifyObjectWithDID()`)
- **Signal-Style Double-Ratchet Session (`ratchet.ts`):**
  - Offline-synchronized X25519 ECDH root agreement (`ForwardSecretSession.create()`) using locale-independent DID ordering
  - Directional HMAC-SHA256 send/receive chain advancement erasing consumed message keys immediately (`encrypt()`, `decrypt()`)
  - Ephemeral X25519 DH root key ratcheting on peer turn switch and periodically (`DEFAULT_DH_RATCHET_INTERVAL = 20`) for Post-Compromise Security (PCS)
  - Full canonical packet-header authentication bound into per-message AEAD keys, RFC 7748 low-order key rejection, atomic decrypt state commit, persisted `prevSendChainLen`, and globally bounded `skippedKeys`
- **Decentralized Group E2E Channels (`groupEncryption.ts`):**
  - Structurally validated admin-signed `GroupCharter` wrapping a 32-byte symmetric channel key individually for every member DID
  - `rotateGroupCharter()` bumping epoch (`v+1`) and rotating the shared key to exclude removed/evicted members cryptographically

---

## 3. Conflict-Free Offline Synchronization (`src/primitives/`)

- **LWW-Map & Delta Sync (`crdtSync.ts`):**
  - `CRDTSyncDoc` with pure Lamport logical clocks (`clock -> actorDID` tie-breaking immune to wall-clock skew), prototype-pollution guards, and tombstoned deletions
  - Compact binary wire serialization (`save()`, `loadAndMerge()`)
  - Incremental delta exports via `getClock()`/`diffSince()` (2-party) and `getVersionVector()`/`diffSinceVector()` (sound N-replica sync)
- **Extended CRDT Types (`crdtExtensions.ts`):**
  - `CRDTSet` (Observed-Remove Set with unique add tags and `canonicalJson` value equality)
  - `CRDTCounter` (Positive-Negative Counter with finite non-negative validation on local ops & remote merges)
  - `CRDTList` (Locale-independent Lamport + ASCII DID causal ordered sequence)

---

## 4. W3C Verifiable Credentials, Presentations & Revocation (`src/primitives/credentials.ts`)

- **Offline Credential Issuance & Verification:** Canonical-JSON W3C VC profile (`Ed25519Signature2020`, signing both claims and `proofOptions`) with strict `expirationDate` validation
- **Salted Selective Disclosure:** `issueSelectiveCredential()`, `deriveDisclosedCredential()`, and `verifyDisclosedCredential()` revealing chosen attributes via canonical salted SHA-256 commitments
- **Challenge- & Domain-Bound Verifiable Presentations:** `createVerifiablePresentation()` and `verifyVerifiablePresentation()` enforcing challenge, `expectedDomain`, timestamp freshness, non-empty credential bundle, and holder-subject binding
- **Numeric Predicates:** Offline signed threshold assertions (`issueNumericPredicate()`, `verifyNumericPredicate()` with optional semantic `expected` constraints)
- **Offline Revocation Registry:** Composite-keyed `(issuer, credentialId)` `RevocationRegistry` preventing cross-issuer overwrite / un-revocation attacks

---

## 5. Relay Contribution Layer (`/playdate/relay/1.0.0`, `src/relay/`)

- **Automatic Capability Detection (`capabilityDetection.ts`, `relayContribution.ts`):** Evaluates Battery Status, configurable STUN/ICE heuristic (filtering private IPs) or injected AutoNAT probe, and `relay_opt_out` to choose `server` vs. `client` mode; passes `serverOptions` cleanly
- **Resource-Bounded Circuit Relay Policy (`relayServer.ts`):** Default quotas (`50` max connections, `25` max reservations, `120s` duration, `32 KB` data limit), signed `RelayAnnouncement`s, mandatory reservation check inside `acceptConnection()` when `requireSignedReservations: true`, and negative-byte rejection
- **Relay Discovery (`relayDiscovery.ts`):** DHT query with signed announcement verification (`requireSignedAnnouncements`), mandatory local latency probing (blocks spoofed self-reported latencies), 5-minute local cache, and DID blacklisting
- **Bootstrap Failover (`bootstrapRelay.ts`):** Automatic rotation across comma-separated bootstrap multiaddrs (`BootstrapRelayManager`)

---

## 6. Full Mesh Network Stack — Layers 1–7 (`src/mesh/`)

- **Layer 1: Multi-Hop Mesh Relay (`/playdate/mesh/1.0.0`):**
  - Authenticated nested X25519 onion encryption (`onionEncryption.ts`) with Ed25519-signed sender binding, linear `~117 B/hop` binary hop framing, sealed outer routing envelopes (`senderId`/`recipientId: 'onion-sealed'`, `hopPath: []`), and per-hop `messageId` rotation
  - Uniform fixed-bucket packet padding (`[256, 1024, 4096, 16384, 49152]`, `padding.ts`) masking payload size
  - Controlled-flood `PathDiscovery` (signed `maxTtl = 7`, freshness check, bounded 60s dedupe, endpoint-validated responses, and **hop-by-hop reverse-routed responses** supporting 4+ hop TCP/radio chains)
  - `HopRouter` envelope validation (`[-60s, +5m]` window aligned with 60s replay cache, `payloadSize` parity, full-payload SHA-512 Ed25519 check)
  - Bounded delay-tolerant `MessageStore` (`100` msgs FIFO, `64 KB` max frame, `24h` TTL, `30s–10m` exponential backoff, bounded `importState`)
  - Large-payload chunking (`chunking.ts`, `sendLarge()` `<= 48 KB` frames, max 1,024 chunks, bounded `ChunkReassembler` + `fullSha256`)
  - Hop-by-hop reverse-routed signed `DeliveryConfirmation` ACKs verified against intended recipient (`onAck()`, `receiveAck()`) & policy-gated `epidemicFallback` carry-forward (`meshNode.ts`)
  - Simulated multi-node test harness (`VirtualMeshNetwork`)
- **Pub/Sub & Capability Overlays:**
  - Decentralized topic broadcast (`pubsub.ts` — `/playdate/pubsub/1.0.0`, `TopicMesh`) with DID signatures, bounded TTL (`<= 10`), and bounded 60s dedupe
  - Protocol capability & SemVer handshake (`capabilities.ts` — `/playdate/caps/1.0.0`, `negotiateCapabilities()`)
- **Layer 2: Distributed Naming (`/playdate/naming/1.0.0`):**
  - Validated self-certifying `.playdate` DHT names (`NameRegistry`, `NameResolver` with `bypassCache`)
  - Locale-independent anti-squatting resolution, owner-signed `transferName()` (preserving verifiable signatures), long-lived `revokeName()` tombstones preventing resurrection, and batch-hardened `GossipNamingDHT`
- **Layer 3: Topology Management (`/playdate/topology/1.0.0`):** Fresh monotonic signed neighbor announcements, bounded BFS path queries (`maxPaths = 64`), `10m` unreachable / `60m` eviction aging with inbound-edge scrubbing, and snapshot export/import
- **Layer 4: Congestion Control (`/playdate/congestion/1.0.0`):** Forwarding (`10/s`), bandwidth (`100 KB/s`), and queue (`50`) bounds, `>= 80%` monotonic signed `BackpressureSignal`, and load/trust-aware `AdaptiveRouter`
- **Layer 5: Mesh Security (`/playdate/trust/1.0.0`):** Bounded per-DID trust scores (`0–100`, thresholds `80/40/10`, permanent route-poisoning ban), exact Edmonds-Karp max-flow `hasEclipseResistance()` over trusted nodes, and 4-leading-zero SHA-256 DID PoW Sybil defense
- **Layer 6: Gateway Protocol (`/playdate/gateway/1.0.0`):** Fresh bandwidth-sorted gateway discovery, bounded TTL-expiring DID-signed offline cached responses (`InternetBridge`), and SSRF/redirect/streaming-hardened `FetchInternetForwarder`
- **Layer 7: Transports & Live Links (`/playdate/transport/1.0.0`):**
  - Priority transport selection (`WiFi Direct > 10 KB` → `Bluetooth <= 10 KB` → `WebRTC` → `LoRa` → `Multi-hop fallback`)
  - Pluggable `RadioDriver` adapters + configurable `BroadcastChannelTransport` / `MemoryBroadcastBus` (with `'bye'` peer cleanup)
  - Live Node.js TCP mesh adapter (`TcpMeshPeer`, dynamic `node:net`, mutual Ed25519 challenge-response, handshake timeout, `maxConnections`, serialized frame queue, and 4+ hop reverse routing)

---

## 7. Unified Node Coordinator, CLI & Interop Tooling (`src/`)

- **All-In-One Coordinator (`playDateNode.ts`):** `PlayDateNode` unifying encrypted custody, audit logging, PoW admission, `.playdate` naming, chunked mesh sends, ACKs, credentials/revocation, Double-Ratchet sessions, DID-signed snapshots (`exportSnapshot`/`fromSnapshot`), and passphrase-encrypted snapshots (`exportEncryptedSnapshot`/`fromEncryptedSnapshot`)
- **Terminal CLI (`src/cli.ts` → `dist/cli.js` / `playdate`):** Commands for `identity create`, `pow mine`, `vc issue`, `vc verify`, `audit verify`, `recovery split`, `recovery combine`, `vectors`, and `benchmark` — with `@filepath` and `-` (stdin) input support to avoid leaking secrets in argv/shell history and symlink-safe entrypoint detection
- **Cross-Language Test Vectors (`vectors.ts`):** Deterministic `generateTestVectors()` reference outputs covering `did:key`, X25519 derivation, canonical JSON, Ed25519 signatures, authenticated onion round-trips, Shamir recovery, and bucket padding
