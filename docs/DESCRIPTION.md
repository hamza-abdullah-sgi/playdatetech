# PlayDateTech — Comprehensive Description Document

**Blockchain without the blockchain.**  
*Standalone Decentralized Trust & Full Mesh Protocol (`@playdatetech/core` v1.2.1)*

---

## 1. Executive Summary

**PlayDateTech** is an open, standalone, server-free decentralized trust and full mesh protocol implemented in strict TypeScript (`@playdatetech/core`). It gives any two or more devices the ability to:
- Verify identity cryptographically without a central authority,
- Communicate end-to-end encrypted with forward-secret ratcheting and group epoch rotation,
- Synchronize shared state offline without conflicts,
- Route arbitrary-size messages across multiple intermediate devices without internet access (with signed ACKs and epidemic carry-forward), and
- Resolve/transfer human-readable `.playdate` names, manage mesh topology and congestion, defend against Sybil/eclipse/route-poisoning attacks, and bridge to the wider internet via policy-gated voluntary gateways.

PlayDateTech is **infrastructure, not a single consumer app**. It is intentionally separated from consumer applications (such as PlayDate Place) so that any team—in family coordination, healthcare, civil infrastructure, journalism, disaster response, or offline enterprise software—can build on the same interoperable trust protocol.

---

## 2. The Unifying Principle

> **No server should ever be required.**

Every layer of PlayDateTech—from identity and encryption to naming, topology, congestion control, security, and multi-hop routing—is designed so that the user's device is the authority, the database, and the network participant. There is no shared public ledger, no token, no gas fee, no mining overhead, and no central database to subpoena or shut down.

---

## 3. Core Architecture & Implemented Stack

### 3.1 Core Primitives (`src/primitives/`)

| Primitive | Module | What It Does |
|---|---|---|
| **01. Decentralized Identity & Recovery** | `identity.ts`, `socialRecovery.ts` | Generates W3C DID 1.0 (`did:key:z...`) Ed25519 keypairs on-device, derives X25519 keys via RFC 7748 birational map rejecting low-order points, validates full key consistency on `importIdentity()`, supports domain-separated key rotation proofs, and provides M-of-N `GF(256)` Shamir social recovery bundles with SHA-512 share commitments. |
| **02. E2E Encryption, Double Ratchet & Groups** | `encryption.ts`, `ratchet.ts`, `groupEncryption.ts` | TweetNaCl `XSalsa20-Poly1305` with RFC 7748 low-order X25519 rejection, ephemeral sealed boxes, Signal-style Double Ratchet (`ForwardSecretSession` with HMAC-SHA256 chains, ephemeral X25519 DH root ratcheting, and full header-bound AEAD keys), validated `GroupCharter` epoch rotation, and JSON-round-trip-safe `canonicalJson()` Ed25519 signatures. |
| **03. Conflict-Free CRDT Sync** | `crdtSync.ts`, `crdtExtensions.ts` | Deterministic LWW-Map (`CRDTSyncDoc` with pure Lamport `clock -> actorDID` tie-breaking, `diffSince()`, and `getVersionVector()`/`diffSinceVector()` N-replica delta sync), canonical-JSON `CRDTSet`, validated `CRDTCounter`, and locale-independent `CRDTList`. |
| **04. Encrypted Local Custody & Backends** | `encryptedStorage.ts`, `storageBackends.ts` | Encrypts records at rest using PBKDF2-SHA256 (persisted iterations) + AES-256-GCM with key-bound AAD across `MemoryStorageBackend`, mutex-serialized Node `FileStorageBackend` (`0o600`), and transaction-complete browser `IndexedDBStorageBackend`. |
| **05. Tamper-Evident Audit Log** | `src/primitives/auditLog.ts` | Concurrency-serialized append-only SHA-256 hash-chained, Ed25519-signed log with deep-cloned `details`, full chain verification (`verifyChain()`), and snapshot import/export. |
| **06. W3C VCs, Selective Disclosure, VPs & Revocation** | `src/primitives/credentials.ts` | Offline canonical-JSON W3C VC issuance/verification (signing claims + `proofOptions`), salted SHA-256 selective disclosure, challenge+domain `VerifiablePresentation`, numeric threshold predicates, and composite-keyed `(issuer, credentialId)` `RevocationRegistry`. |

---

### 3.2 Relay Contribution Layer (`src/relay/` — `/playdate/relay/1.0.0`)

Solves NAT traversal across different networks without PlayDateTech operating a central server:
- **Capability Detection (`capabilityDetection.ts`):** Automatically evaluates Battery Status API (`charging !== false`), public IP reachability (STUN), and `relay_opt_out` to choose **Relay Server Mode** (plugged-in desktop/server) or **Client Mode** (mobile/NAT-constrained).
- **Circuit Relay Policy (`relayServer.ts`):** Signs and announces to Kademlia DHT under `/playdate/relay/1.0.0`, enforces strict resource limits (`maxConnections: 50`, `maxReservations: 25`, `durationLimit: 120s`, `dataLimit: 32 KB`), rejects negative byte counts, and requires active PoW-backed reservations inside `acceptConnection()` when `requireSignedReservations: true`.
- **Relay Discovery (`relayDiscovery.ts`):** Queries DHT providers, verifies signed `RelayAnnouncement`s, excludes blacklisted DIDs, always probes latency locally (`measureLatency`), and caches results for 5 minutes.
- **Architecture Note:** `src/relay/` is the pure-TypeScript protocol policy, reservation, discovery, and failover layer; live cross-NAT packet forwarding requires attaching a concrete libp2p/WebRTC/TLS relay transport.
- **Bootstrap Relay (`bootstrapRelay.ts`):** Supports cold-start failover across comma-separated multiaddrs (`VITE_P2P_CIRCUIT_RELAYS`) until user-contributed relays are self-sustaining.

---

### 3.3 Full Mesh Network Stack (`src/mesh/`), Unified Node & CLI

| Layer | Protocol ID | Modules | Capabilities |
|---|---|---|---|
| **Layer 1: Multi-Hop Mesh Relay** | `/playdate/mesh/1.0.0` | `onionEncryption.ts`, `padding.ts`, `chunking.ts`, `pathDiscovery.ts`, `hopRouter.ts`, `messageStore.ts`, `meshNode.ts`, `pubsub.ts`, `capabilities.ts` | Sender-authenticated nested X25519 onion encryption with linear `~117 B/hop` binary hop framing and sealed outer metadata (`hopPath: []`, fresh per-hop `messageId`), reverse-routed `TTL=7` path discovery, 60s replay/freshness defense, `<= 48 KB` SHA-256-verified chunking (`sendLarge`), hop-by-hop reverse-routed signed `DeliveryConfirmation` ACKs verified against recipient, bounded `MessageStore` with policy-gated epidemic carry-forward, `TopicMesh` Pub/Sub, and SemVer capability negotiation. |
| **Layer 2: Distributed Naming** | `/playdate/naming/1.0.0` | `nameRegistry.ts`, `nameResolver.ts`, `gossipDht.ts` | Validated self-certifying `.playdate` names without ICANN/DNS; locale-independent conflict resolution, owner-signed `transferName()` (signature-verifiable), resurrection-proof `revokeName()` tombstones, and batch-hardened `GossipNamingDHT`. |
| **Layer 3: Topology Management** | `/playdate/topology/1.0.0` | `topologyManager.ts`, `neighborAnnouncer.ts` | Fresh monotonic signed neighborhood announcements, bounded BFS path queries (`maxPaths = 64`), stale-node aging (`10m` unreachable, `60m` eviction with inbound-edge scrubbing), and snapshot persistence. |
| **Layer 4: Congestion Control** | `/playdate/congestion/1.0.0` | `loadManager.ts`, `adaptiveRouter.ts` | Per-device forwarding rate, bandwidth, and queue depth limits; fresh monotonic signed `BackpressureSignal` emitted at `>= 80%` load; load- and trust-aware adaptive routing. |
| **Layer 5: Mesh Security Model** | `/playdate/trust/1.0.0` | `trustScoreManager.ts`, `sybilDefense.ts` | Bounded per-DID routing trust scores (`0–100`, thresholds `80/40/10`), permanent exclusion on route poisoning, exact Edmonds-Karp max-flow eclipse-resistance check (`>= 3` trusted node-disjoint paths), snapshot persistence, and 4-leading-zero SHA-256 DID PoW Sybil defense. |
| **Layer 6: Gateway Protocol** | `/playdate/gateway/1.0.0` | `gatewayManager.ts`, `internetBridge.ts`, `fetchForwarder.ts` | Fresh bandwidth-sorted gateway discovery, SSRF/redirect/streaming-hardened `FetchInternetForwarder`, and bounded TTL-expiring DID-signed offline content caching. |
| **Layer 7: Physical, Bus & TCP Links** | `/playdate/transport/1.0.0` | `transportManager.ts`, `transportManagerLinkAdapter.ts`, 4 radio adapters, `broadcastChannelTransport.ts`, `tcpMeshLink.ts` | Unified `MeshTransport` interface with priority selection, configurable `BroadcastChannelTransport` / `MemoryBroadcastBus` (with `'bye'` cleanup), and live Node.js `TcpMeshPeer` with mutual Ed25519 challenge-response, timeouts, connection caps, serialized frame queue, and 4+ hop reverse routing. |
| **Unified Coordinator & CLI** | SDK Root | `src/playDateNode.ts`, `src/cli.ts`, `src/vectors.ts` | `PlayDateNode` combining vault custody, audit log, PoW, `.playdate` naming, routing, VCs/revocation, Double-Ratchet sessions, DID-signed and AES-256-GCM encrypted snapshots; plus `playdate` Node ESM CLI (`dist/cli.js`) with `@file`/stdin secret input and canonical test vectors. |

---

## 4. PlayDateTech vs. Blockchain

| Property | Blockchain | PlayDateTech |
|---|---|---|
| Cryptographic identity | Yes | Yes (W3C `did:key`) |
| Tamper-evident records | Yes (public ledger) | Yes (private between parties + hash-chained audit log) |
| No central authority | Yes | Yes |
| Works offline | No | Yes (CRDT + delay-tolerant mesh) |
| Private by default | No | Yes (E2E + forward-secret ratchet + onion routing) |
| Transaction fees / mining | Yes | No (lightweight PoW only on new mesh DID registration) |
| User data custody | Partial | Complete (AES-256-GCM local custody) |

---

## 5. Target Sectors & Use Cases

- **Consumer & Family Apps:** Zero-backend scheduling, private family networks, and group-encrypted messaging.
- **Government & Civil Infrastructure:** EU eIDAS 2.0 digital identity wallets with selective claim disclosure, offline revocation, and stateless/refugee identity.
- **Healthcare:** Patient-custodied records and cryptographically signed clinical trial consent without centralized data brokers.
- **Legal & Journalism:** Tamper-evident evidence chains, forward-secret whistleblower channels, and censorship-resistant attribution.
- **Disaster & Remote Response:** Multi-hop delay-tolerant mesh communication and epidemic ferrying over WiFi Direct, Bluetooth 5, and LoRa.

---

## 6. Current Project Status & Verification

- **Package:** `@playdatetech/core` (`v1.2.1`) at `C:\Users\teach\Projects\PlayDateTech`
- **Build & Type Safety:** Strict TypeScript (`npm run type-check`: **0 errors**; `npm run build` compiles native Node/Browser ESM + `.d.ts` declarations to `dist/` including `dist/cli.js`).
- **Automated Tests:** `npm run test:coverage` (Vitest + V8) — **19 test suites, 141 tests passing** (**98.92% statements/lines, 98.27% functions, 95.37% branches**, meeting `>= 95%` global thresholds on all 4 metrics) across unit, security-audit regression, full-stack E2E, live 3-node & 4-node localhost TCP mesh links, black-box `dist/index.js` functional + `dist/cli.js` tests, performance/stress, and property-based/fuzz suites.
- **Platform Note (Layer 7 Radios & Relay Transport):** All protocol logic, pure-software bus transports (`BroadcastChannelTransport`), HTTP fetch forwarders, and radio/relay policy layers (`src/relay/`, `src/mesh/transport/`) are implemented and tested in TypeScript. Running physical WiFi Direct, Bluetooth 5 mesh advertising, or LoRa on mobile/embedded devices requires attaching native platform `RadioDriver` implementations, and live cross-NAT circuit relay forwarding requires attaching a concrete libp2p/WebRTC/TLS transport to `RelayServer`.
