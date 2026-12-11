# Changelog — PlayDateTech (`@playdatetech/core`)

## [1.2.1] — Security Hardening, Authenticated Onion Routing, Multi-Hop TCP Reverse Routing & Packaging Fixes

### Security Fixes
- **Signal Double Ratchet Header Auth & Low-Order X25519 Rejection (`src/primitives/ratchet.ts`, `identity.ts`, `encryption.ts`):** Bound the full canonical `RatchetPacket` header (`dhPublicKey`, `dhAcked`, `dhEpoch`, `prevChainLen`, `step`, DIDs) into each message's per-step AEAD key; switched chain/root KDFs to HMAC-SHA256; added RFC 7748 Section 6.1 contributory X25519 checks (`safeX25519Before`) rejecting all-zero/low-order points; persisted `prevSendChainLen` across snapshots; replaced locale-dependent `localeCompare` with ASCII code-point order; capped `skippedKeys` globally.
- **Authenticated Onion Layers & Sealed Outer Envelopes (`src/mesh/onionEncryption.ts`, `hopRouter.ts`, `meshNode.ts`):** Signed the innermost onion layer with the sender's Ed25519 key (`domain: "pdt-onion-final-v2"`, bound to `recipientDID`, `messageId`, `reversePath`, and `payloadHash`) to eliminate sender DID spoofing; stripped plaintext `hopPath` and final `recipientId` from outer routing envelopes (`'onion-sealed'`, `hopPath: []`) and rotated fresh per-hop `messageId`s; replaced nested base64 JSON hop wrapping with compact binary hop framing (`~117 B/hop`).
- **Composite-Keyed `RevocationRegistry` (`src/primitives/credentials.ts`):** Keyed revocation entries by `(issuer, credentialId)` to block cross-issuer overwrite / un-revocation attacks; signed `proofOptions` in VCs; enforced `NaN` expiration checks, `expectedDomain` & freshness & non-empty bundles in `verifyVerifiablePresentation()`, and semantic `expected` constraints in `verifyNumericPredicate()`.
- **SSRF, Redirect & Streaming Cap Hardening (`src/mesh/gateway/fetchForwarder.ts`):** Blocked private/loopback/link-local/cloud-metadata hosts by default (`isPrivateOrLoopbackHost`), set `redirect: 'error'` to prevent 3xx allowlist bypass, and stream-read response bodies via `ReadableStream` aborting immediately upon exceeding `maxResponseBytes`.
- **Relay Reservation Enforcement & Signed Discovery (`src/relay/relayServer.ts`, `relayDiscovery.ts`, `relayContribution.ts`, `capabilityDetection.ts`):** Enforced active reservations in `RelayServer.acceptConnection()` when `requireSignedReservations: true`; rejected negative byte counts in `recordDataTransfer()`; added signed `RelayAnnouncement`s (`signRelayAnnouncement`/`verifyRelayAnnouncement`), mandatory local latency probing in `RelayDiscovery`, `serverOptions` passthrough in `initRelayContribution`, and private-IP filtering + timer cleanup in `defaultCheckPublicReachability()`.
- **Encrypted Custody, AAD Key-Binding & Concurrency (`src/primitives/encryptedStorage.ts`, `storageBackends.ts`, `auditLog.ts`, `playDateNode.ts`):** Added key-bound AES-GCM AAD (`pdt-vault-v1:<key>`), locked `remove()`, reserved salt-key protection, and persisted PBKDF2 iterations; serialized `FileStorageBackend` writes with unique `0o600` temp files; cleared rejected `IndexedDBStorageBackend` `openDb()` promises and waited on `tx.oncomplete`; serialized `TamperEvidentAuditLog.append()` with deep-cloned `details`; added DID-signed `PlayDateNodeSnapshot` verification plus AES-256-GCM `exportEncryptedSnapshot()`/`fromEncryptedSnapshot()`.
- **CLI Secret Input Hygiene & Symlink Fix (`src/cli.ts`):** Added `@filepath` and `-` (stdin) input support across all secret/JSON commands, preserved newly generated identities in `pow mine` (plus existing-identity PoW mining), and resolved symlinks via `realpathSync()` for `npx playdate` / global installs.

### Protocol & Reliability Fixes
- **4+ Hop Reverse-Routed Discovery & Signed ACKs (`src/mesh/pathDiscovery.ts`, `meshNode.ts`, `tcpMeshLink.ts`, `transportManagerLinkAdapter.ts`):** Implemented hop-by-hop reverse routing for both `PathDiscoveryResponse` and `DeliveryConfirmation` ACKs over real TCP/radio links, verified ACK `recipientDID` against tracked sent messages, enforced signed `maxTtl` & request freshness, and added live 3-node & 4-node TCP multi-hop ACK verification.
- **`.playdate` Naming Revocation Persistence & Gossip Hardening (`src/mesh/naming/nameRegistry.ts`, `gossipDht.ts`):** Extended `revokeName()` tombstones to cover the full remaining TTL of revoked registrations (preventing resurrection), validated label syntax and transfer `newOwnerDID`/TTL while keeping resolved transfer signatures verifiable, replaced `localeCompare`, and anchored fresh records first in `GossipNamingDHT.mergeGossipBatch()`.
- **Topology, Congestion, Trust & TCP Hardening (`topologyManager.ts`, `adaptiveRouter.ts`, `trustScoreManager.ts`, `tcpMeshLink.ts`, `pubsub.ts`, `capabilities.ts`):** Bounded `TopologyManager.findAllPaths()` with BFS (`maxPaths = 64`), enforced monotonic announcement/backpressure timestamps, scrubbed inbound edges on eviction, replaced greedy eclipse check with exact Edmonds-Karp max-flow over trusted nodes, made route-poisoning bans permanent, eliminated `TcpMeshPeer` async buffer races and duplicate-socket close races, added handshake timeouts & `maxConnections`, fixed SemVer comparison in `negotiateCapabilities()`, added `PUBSUB`/`CAPS` to `PROTOCOL_IDS`, and bounded all in-memory tracking maps.
- **CRDTs, Identity, Social Recovery & Packaging (`crdtSync.ts`, `crdtExtensions.ts`, `identity.ts`, `socialRecovery.ts`, `encryption.ts`, `package.json`):** Fixed `canonicalJson` `undefined` omission & `Date` handling, verified full Ed25519/X25519 consistency in `importIdentity()`, added pure Lamport tie-breaking and `getVersionVector()`/`diffSinceVector()` N-replica delta sync, added SHA-512 per-share commitments (`verifyGuardianShare`), renamed `crdtExtensionsHelpers` exports to `encodeUtf8`/`decodeUtf8`, and added `"files": ["dist", "README.md", "LICENSE", "CHANGELOG.md"]` + `"prepublishOnly"` to `package.json`.

### Verification
- `npm run type-check`: **0 errors**
- `npm run build`: Clean ESM (`dist/index.js`), CLI (`dist/cli.js`), and `.d.ts` output
- `npm pack --dry-run`: Clean publishable tarball including `dist/` and excluding tests, PDFs, coverage, and archives
- `npm run test:coverage` (`vitest run --coverage`): **19 / 19** suites, **141 / 141** tests passing (**98.92%** statements/lines, **98.27%** functions, **95.37%** branches — all `>= 95%` thresholds satisfied)

---

## [1.2.0] — Social Recovery, Extended CRDTs, Pub/Sub, Uniform Padding, Live TCP Mesh & Interop Vectors

### Added
- **M-of-N Social Key Recovery (`src/primitives/socialRecovery.ts`):** `splitSecretShamir`, `combineSharesShamir` over `GF(256)` (`0x11b`), plus guardian-sealed `createSocialRecoveryBundle`, `unwrapGuardianShare`, and `recoverIdentityFromShares`.
- **Extended CRDTs & Delta Sync (`src/primitives/crdtSync.ts`, `crdtExtensions.ts`):** Added `CRDTSyncDoc.diffSince()` / `getClock()` low-bandwidth delta sync plus `CRDTSet` (OR-Set), `CRDTCounter` (PN-Counter), and `CRDTList` (causal sequence).
- **Challenge-Bound Verifiable Presentations & Predicates (`src/primitives/credentials.ts`):** `createVerifiablePresentation`, `verifyVerifiablePresentation`, `issueNumericPredicate`, and `verifyNumericPredicate`.
- **Uniform Traffic Bucket Padding (`src/mesh/padding.ts`):** Fixed-bucket framing (`[256, 1024, 4096, 16384, 49152]`) via `padToBucket` / `unpadFromBucket`.
- **Decentralized Pub/Sub Overlay (`src/mesh/pubsub.ts` — `/playdate/pubsub/1.0.0`):** `TopicMesh` with DID-signed messages, 60s `messageId` deduplication, and multi-hop forwarding.
- **Gossip-Replicated Naming DHT (`src/mesh/gossipDht.ts`):** `GossipNamingDHT` with signature-checked `exportGossipBatch()` / `mergeGossipBatch()`.
- **Protocol Capability Negotiation (`src/mesh/capabilities.ts` — `/playdate/caps/1.0.0`):** `createCapabilityAd`, `verifyCapabilityAd`, and `negotiateCapabilities`.
- **Live Node.js TCP Mesh Link (`src/mesh/transport/tcpMeshLink.ts`):** `TcpMeshPeer` dynamic `node:net` socket adapter enabling cross-process multi-hop onion routing and signed ACKs with zero external dependencies.
- **Canonical Test Vectors & Expanded CLI (`src/vectors.ts`, `src/cli.ts`):** Added `generateTestVectors()` and CLI commands `audit verify`, `recovery split`, `recovery combine`, `vectors`, and `benchmark`.

### Verification
- `npm run type-check`: **0 errors**
- `npm run build`: Clean ESM + CLI (`dist/cli.js`) + `.d.ts` output
- `npx vitest run --coverage`: **14 / 14** suites, **113 / 113** tests passing (**98.24%** statements/lines, **97.69%** functions, **92.00%** branches)

## [1.1.0] — Pure-Software Security, Mesh Reliability & Unified Coordinator Upgrade

### Added
- **Forward-Secret Session Ratchet (`src/primitives/ratchet.ts`):** `ForwardSecretSession` using X25519 ECDH root agreement, SHA-256 chain key advancement, `nacl.secretbox` per-step keys, bounded out-of-order skipped-key support, and `exportState()`/`importState()`.
- **Decentralized Group E2E Encryption (`src/primitives/groupEncryption.ts`):** `createGroupCharter`, `rotateGroupCharter`, `verifyGroupCharter`, `unwrapGroupKey`, `encryptGroupMessage`, and `decryptGroupMessage` with per-epoch key rotation to exclude removed members.
- **Credential Revocation & Selective Disclosure (`src/primitives/credentials.ts`):** `RevocationRegistry`, `createRevocationEntry`, `verifyRevocationEntry`, optional revocation checking inside `verifyVerifiableCredential`, plus salted SHA-256 commitment credentials (`issueSelectiveCredential`, `deriveDisclosedCredential`, `verifyDisclosedCredential`).
- **Durable Software Storage Backends & Audit Snapshots (`src/primitives/storageBackends.ts`, `src/primitives/auditLog.ts`):** `FileStorageBackend` (Node `fs/promises` dynamic import), `IndexedDBStorageBackend` (browser Web IndexedDB), and verified `exportEntries()`/`importEntries()` on `TamperEvidentAuditLog`.
- **Large Payload Chunking, Signed ACKs & Working Epidemic Fallback (`src/mesh/chunking.ts`, `src/mesh/meshNode.ts`, `src/mesh/hopRouter.ts`):** `splitPayloadIntoChunks` + `ChunkReassembler`, `MeshNode.sendLarge()` across multi-hop routes, signed `DeliveryConfirmation` receipts (`onAck`/`receiveAck`), working `epidemicOptIn` DTN store-and-carry forwarding across disconnected peers, plus `exportState()`/`importState()` snapshots across `MessageStore`, `TrustScoreManager`, and `TopologyManager`.
- **`.playdate` Name Transfers & Early Revocation (`src/mesh/naming/nameRegistry.ts`, `nameResolver.ts`):** Owner-signed `transferName()`, early `revokeName()`, `bypassCache` resolution flag, and `MemoryNamingDHT.exportSnapshot()`/`importSnapshot()`.
- **Software Transport & Bridge Adapters (`src/mesh/transport/broadcastChannelTransport.ts`, `src/mesh/gateway/fetchForwarder.ts`):** `BroadcastChannelTransport` / `MemoryBroadcastBus` local bus mesh without radio hardware, and policy-bounded `FetchInternetForwarder`.
- **Unified `PlayDateNode` Coordinator (`src/playDateNode.ts`):** Single ergonomic node API uniting vault custody, audit logging, PoW admission, `.playdate` naming, multi-hop/large messaging, VCs/revocation, ratchets, and full node snapshot restore (`exportSnapshot` / `PlayDateNode.fromSnapshot`).

### Verification
- `npm run type-check`: **0 errors**
- `npm run build`: Clean ESM + `.d.ts` output in `dist/`
- `npx vitest run --coverage`: **12 / 12** suites, **104 / 104** tests passing (**98.51%** statements/lines, **98.03%** functions, **92.50%** branches)

## [1.0.0] — Initial Protocol & Full Mesh Implementation

### Added
- **Core Primitives (`src/primitives/`):**
  - W3C DID 1.0 (`did:key` / Ed25519) with RFC 7748 deterministic X25519 box key derivation, import/export integrity verification, and signed key rotation proofs (`identity.ts`).
  - TweetNaCl `XSalsa20-Poly1305` authenticated encryption, ephemeral sealed boxes, and canonical JSON Ed25519 signing/verification (`encryption.ts`).
  - Deterministic LWW-Map CRDT sync with Lamport logical clocks, tombstoned deletes, and binary wire serialization (`crdtSync.ts`).
  - PBKDF2-SHA256 + AES-256-GCM encrypted local storage (`encryptedStorage.ts`).
  - Tamper-evident hash-chained, Ed25519-signed security audit log (`auditLog.ts`).
  - Offline W3C Verifiable Credentials issuance and verification, eIDAS 2.0 aligned (`credentials.ts`).
- **Relay Contribution Layer (`src/relay/` — `/playdate/relay/1.0.0`):**
  - Device capability detection (Battery Status API, STUN public reachability, `relay_opt_out`), Circuit Relay v2 server with connection/reservation/duration/data limits, DHT discovery with latency sorting and 5-minute caching, and cold-start bootstrap relay failover.
- **Layer 1: Multi-Hop Mesh Relay (`src/mesh/` — `/playdate/mesh/1.0.0`):**
  - Multi-layer X25519 onion encryption (`onionEncryption.ts`), TTL=7 controlled-flood path discovery with loop/replay caches (`pathDiscovery.ts`), envelope validation & forwarding (`hopRouter.ts`), bounded delay-tolerant store-and-forward with exponential backoff (`messageStore.ts`), and `MeshNode` + `VirtualMeshNetwork` (`meshNode.ts`).
- **Full Mesh Network Layers 2–7 (`src/mesh/*`):**
  - Layer 2: Distributed `.playdate` naming registry & resolver (`/playdate/naming/1.0.0`).
  - Layer 3: Weighted topology graph & signed neighborhood announcements (`/playdate/topology/1.0.0`).
  - Layer 4: Per-device forwarding/bandwidth/queue limits, 80% backpressure signaling, and load-aware adaptive routing (`/playdate/congestion/1.0.0`).
  - Layer 5: 0–100 device trust scores, route-poisoning exclusion, eclipse-resistance path diversity checks, and 4-leading-zero SHA-256 DID Proof-of-Work Sybil defense (`/playdate/trust/1.0.0`).
  - Layer 6: Voluntary internet gateway discovery, opaque payload forwarding, and DID-signed offline content caching (`/playdate/gateway/1.0.0`).
  - Layer 7: Unified `MeshTransport` abstraction & priority-ordered selector across WiFi Direct, Bluetooth 5, WebRTC, LoRa, and Multi-Hop fallback (`/playdate/transport/1.0.0`).
- **Verification:** Strict TypeScript (`tsc --noEmit`), ESM + `.d.ts` build (`dist/`), and 31 automated unit & multi-device E2E mesh tests across 4 Vitest suites.
