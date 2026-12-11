# PlayDateTech — Master Test Plan (`@playdatetech/core` v1.2.1)

**Document Date:** 2026-12-10  
**Repository:** `C:\Users\teach\Projects\PlayDateTech` (`@playdatetech/core` v1.2.1)

## 1. Purpose, Scope & Zero-Cheating Engineering Policy

This Master Test Plan defines the verification architecture, per-module test matrix, security and adversarial gates, enforced **`>= 95%` V8 coverage policy across all four metrics**, and field release criteria for **PlayDateTech (`@playdatetech/core` v1.2.1)**.

### In Scope
- Core Cryptographic, CRDT & Custody Primitives (`src/primitives/*`)
- Circuit Relay v2 Contribution Layer (`/playdate/relay/1.0.0`, `src/relay/*`)
- Layer 1 Multi-Hop Onion Relay, Chunking, Pub/Sub & Padding (`src/mesh/*`)
- Full Mesh Layers 2–7 (Naming DHT, Gossip DHT, Topology, Congestion Control, Sybil Defense/Trust, Internet Gateway, Physical/Local Transports including live localhost TCP sockets `TcpMeshPeer` & `BroadcastChannelTransport`)
- Unified `PlayDateNode` Coordinator, Canonical Test Vectors, & Native ESM CLI (`src/playDateNode.ts`, `src/vectors.ts`, `src/cli.ts`)
- Full-Stack End-to-End, Functional (`dist/index.js` black-box), Stress & Property/Fuzz Suites

### Anti-Mocking Verification Rule
- Cryptographic primitives (`tweetnacl`, Web Crypto PBKDF2/AES-GCM/SHA-256), PoW mining (`difficulty = 4`), `GF(256)` Shamir recovery, onion wrapping/unwrapping, and CRDT merges execute natively with zero stubbing.
- `FileStorageBackend` runs against real temporary directories on disk via `node:fs/promises`.
- `TcpMeshPeer` multi-hop and security-rejection tests bind real loopback `node:net` TCP sockets over `127.0.0.1`.
- Functional verification (`playdatetech.functional.test.ts`) imports compiled production artifacts (`dist/index.js` and `dist/cli.js`) and executes end-to-end journeys.

---

## 2. Test Environment, Commands & Enforced Coverage Thresholds

- **Runtime:** Node.js `v22.22.1` (ESM) + Web Crypto API (`globalThis.crypto.subtle`)
- **Test Runner & Coverage:** Vitest `v2.1.9` + `@vitest/coverage-v8` `v2.1.9` (`environment: 'node'`)
- **Compiler Gate:** TypeScript `^5.6.3` (`strict`, `noUnusedLocals`, `noUnusedParameters`, `noFallthroughCasesInSwitch`)
- **Enforced Global Thresholds (`vitest.config.ts` across `src/**/*.ts`):**
  - **Statements:** `>= 95%`
  - **Branches:** `>= 95%`
  - **Functions:** `>= 95%`
  - **Lines:** `>= 95%`

```bash
npm run type-check     # tsc --noEmit (must exit 0)
npm run build          # tsc -p tsconfig.build.json (must exit 0 -> ./dist)
npm test               # vitest run (19 suites, 141 tests)
npm run test:coverage  # vitest run --coverage (enforces >= 95% on all 4 metrics)
```

---

## 3. Complete Automated Test Suite Inventory (19 Suites, 141 Tests)

| # | Test File | Category | Tests | Coverage & Verification Focus |
|---|---|---|---|---|
| 1 | `tests/primitives/identity.test.ts` | Unit / Crypto | 19 | `identity.ts`: Ed25519↔X25519 key conversion, `did:key` round-trip, malformed key/DID errors, seeded/random creation, export/import, key rotation proofs |
| 2 | `tests/primitives/encryption.test.ts` | Unit / Crypto | 9 | `encryption.ts`: binary/empty `XSalsa20-Poly1305`, Unicode DID E2E, ephemeral sealed boxes, canonical JSON, Ed25519 sign/verify & tamper rejection |
| 3 | `tests/primitives/primitives.test.ts` | Unit / Storage / VC | 12 | `CRDTSyncDoc`, `MemoryStorageBackend`, `EncryptedLocalStorage`, `TamperEvidentAuditLog`, core `credentials.ts` |
| 4 | `tests/primitives/v1_1_crypto_and_storage.test.ts` | Unit / v1.1+ Crypto & Custody | 5 | `ForwardSecretSession` Signal Double Ratchet (FS + PCS post-compromise healing, periodic & per-turn X25519 DH rotation, atomic failure rejection), `GroupCharter` rotation, VC revocation, File & IDB vaults |
| 5 | `tests/primitives/v1_2_primitives.test.ts` | Unit / v1.2 Recovery, CRDT & VPs | 3 | M-of-N `GF(256)` Shamir recovery bundles, delta CRDT sync, `CRDTSet`, `CRDTCounter`, `CRDTList`, challenge-bound `VerifiablePresentation`, numeric predicates |
| 6 | `tests/primitives/primitives_edge_coverage.test.ts` | Unit / Edge & Guard Parity | 4 | Negative/guard/tamper paths for `CRDTSet.has`, `CRDTCounter`, `CRDTList` clock tie-breakers & tombstones, `verifyVerifiablePresentation`, `EncryptedLocalStorage` invalid records, `decryptGroupMessage`, ratchet `maxSkip`, Shamir errors, `FileStorageBackend` corrupt array backup & `IndexedDBStorageBackend` upgrade/keys/delete |
| 7 | `tests/relay/relay.test.ts` | Unit / Relay | 15 | `capabilityDetection.ts` (STUN + battery), `RelayServer`, `RelayDiscovery`, `initRelayContribution`, `BootstrapRelayManager` |
| 8 | `tests/relay/relay_and_cli_coverage.test.ts` | Unit / Relay & CLI Parity | 2 | `runCli` `DEFAULT_IO` console paths, all invalid CLI argument/JSON error paths, `BootstrapRelayManager` default ping/failover, `RelayDiscovery` latency probing, `RelayServer` unstarted & PoW/timestamp/capacity rejections |
| 9 | `tests/mesh/meshRelay.test.ts` | Unit / Multi-Node | 6 | `onionEncryption.ts`, `PathDiscovery`, `HopRouter`, `MessageStore`, `MeshNode`, `VirtualMeshNetwork` |
| 10 | `tests/mesh/fullMeshLayers.test.ts` | Unit / Full Stack Layers 2–7 | 13 | `NameRegistry`, `NameResolver`, `TopologyManager`, `NeighborAnnouncer`, `LoadManager`, `AdaptiveRouter`, `TrustScoreManager`, `sybilDefense`, `GatewayManager`, `InternetBridge`, `TransportManager`, radio adapters |
| 11 | `tests/mesh/v1_1_mesh_and_node.test.ts` | Integration / v1.1 Mesh & Node | 5 | `.playdate` name transfer/revocation, `>64 KB` chunking & signed ACKs, epidemic DTN carry, `FetchInternetForwarder`, `BroadcastChannelTransport`, `PlayDateNode` coordinator & snapshots |
| 12 | `tests/mesh/v1_2_mesh_tcp_cli.test.ts` | Integration / v1.2+ TCP & CLI | 4 | Fixed-bucket packet padding, `TopicMesh` Pub/Sub, `GossipNamingDHT`, SemVer capability negotiation, live 3-node & 4-node loopback `TcpMeshPeer` sockets with reverse-routed signed ACKs, `vectors.ts`, extended CLI |
| 13 | `tests/mesh/mesh_and_transports_coverage.test.ts` | Unit / Live Socket & Edge Parity | 4 | Capability/onion/chunk mismatch & `decodeChunkPacket`, `TopicMesh` forwarder fault tolerance, `HopRouter` recipient mismatch & poisoned hop drop, `PathDiscovery` bad sig/TTL=1 drop, `MessageStore` eviction/expired import, `FetchInternetForwarder` GET defaults, native `BroadcastChannel` shim, `TransportManagerLinkAdapter`, live `TcpMeshPeer` oversize/unauthenticated/malformed frames & closed-port connect rejection |
| 14 | `tests/security_hardening_and_wiring.test.ts` | Security / Cross-Layer Wiring | 8 | `PlayDateNode` full policy wiring (`TrustScoreManager`, `LoadManager`, `AdaptiveRouter`, `requirePoW`, `TransportManagerLinkAdapter`), envelope tampering & PoW spoofing blocks |
| 15 | `tests/security_audit_regressions.test.ts` | Security / v1.2.1 Audit Regressions | 9 | Double-Ratchet header MitM & low-order X25519 rejection, onion sender-spoofing block, composite `RevocationRegistry` un-revocation defense, AES-GCM AAD key-binding, `FileStorageBackend`/`AuditLog` concurrency, CRDT version-vector sync, Shamir share commitments, naming revocation persistence, SSRF/redirect/streaming caps, `RelayServer` reservation enforcement, Edmonds-Karp max-flow eclipse check, encrypted/signed `PlayDateNode` snapshots, `TcpMeshPeer` timeouts/caps, & CLI `@file`/stdin secrets |
| 16 | `tests/e2e/playdatetech.e2e.test.ts` | Full-Stack E2E | 7 | 7 cross-layer end-to-end protocol workflows including 5-device concurrent routing & sealed outer envelope verification |
| 17 | `tests/functional/playdatetech.functional.test.ts` | Black-Box (`dist/index.js`, `dist/cli.js`) | 7 | Complete application journeys `FUNC-01`–`FUNC-06` against built ESM SDK + `dist/cli.js` (`FUNC-07`) |
| 18 | `tests/stress/performance_and_stress.test.ts` | Performance & Stress | 5 | 7-hop max-depth onion chain, 60-node congestion-aware pathfinding, `difficulty = 4` PoW mining, `250 × 64 KB` store saturation, 50-message burst across 10-node mesh |
| 19 | `tests/fuzz/property_and_fuzz.test.ts` | Property-Based & Fuzz | 4 | 30 randomized CRDT algebraic checks, 100 malformed binary fuzz inputs, browser global checks, `AdaptiveRouter` tie-breakers |
| **Total** | **19 Test Suites** | **All Automated Layers** | **141** | **All passing (`exit 0`) — `>= 95%` Stmts / Branches / Funcs / Lines** |

---

## 4. Requirements Traceability Matrix

| Protocol Layer | Specification Requirement | Source Module(s) | Primary Verification Suites | Status |
|---|---|---|---|---|
| **Primitive 01 & 03** | W3C `did:key` Ed25519/X25519, `XSalsa20-Poly1305`, sealed boxes, key rotation | `identity.ts`, `encryption.ts` | `identity.test.ts`, `encryption.test.ts` | Pass |
| **Primitive 04 & CRDT+** | Offline CRDT map sync, `CRDTSet`, `CRDTCounter`, `CRDTList` | `crdtSync.ts`, `crdtExtensions.ts`, `crdtExtensionsHelpers.ts` | `primitives.test.ts`, `v1_2_primitives.test.ts`, `primitives_edge_coverage.test.ts` | Pass |
| **Primitive 06 & Custody** | AES-256-GCM + PBKDF2 vault, File & IndexedDB storage backends | `encryptedStorage.ts`, `storageBackends.ts` | `primitives.test.ts`, `v1_1_crypto_and_storage.test.ts`, `primitives_edge_coverage.test.ts` | Pass |
| **Forward Secrecy & Groups** | Bilateral `ForwardSecretSession` ratchet, `GroupCharter` epoch rotation | `ratchet.ts`, `groupEncryption.ts` | `v1_1_crypto_and_storage.test.ts`, `primitives_edge_coverage.test.ts` | Pass |
| **Social Recovery** | `GF(256)` M-of-N Shamir split/combine & guardian-sealed identity bundles | `socialRecovery.ts` | `v1_2_primitives.test.ts`, `primitives_edge_coverage.test.ts` | Pass |
| **eIDAS 2.0 / VCs / VPs / Audit** | Offline VCs, selective disclosure, challenge VPs, revocations, hash-chained `AuditLog` | `credentials.ts`, `auditLog.ts` | `primitives.test.ts`, `v1_2_primitives.test.ts`, `primitives_edge_coverage.test.ts` | Pass |
| **Relay Contribution** | Capability probing, Circuit Relay v2 limits + PoW reservations, DHT discovery | `src/relay/*.ts` | `relay.test.ts`, `relay_and_cli_coverage.test.ts`, `playdatetech.e2e.test.ts` | Pass |
| **Mesh Layer 1 & Overlays** | Onion layers, fixed bucket padding, TTL=7 discovery, replay cache, chunking, pubsub | `src/mesh/*.ts` | `meshRelay.test.ts`, `v1_1_mesh_and_node.test.ts`, `v1_2_mesh_tcp_cli.test.ts`, `mesh_and_transports_coverage.test.ts` | Pass |
| **Mesh Layers 2–7** | `.playdate` DHT naming, gossip DHT, topology, congestion, trust/PoW, gateway, TCP/BC/radio transports | `src/mesh/{naming,topology,congestion,security,gateway,transport}/*.ts` | `fullMeshLayers.test.ts`, `security_hardening_and_wiring.test.ts`, `mesh_and_transports_coverage.test.ts` | Pass |
| **SDK Coordinator & CLI** | `PlayDateNode` full wiring & snapshots, canonical test vectors, native ESM `playdate` CLI | `playDateNode.ts`, `vectors.ts`, `cli.ts`, `index.ts` | `v1_1_mesh_and_node.test.ts`, `v1_2_mesh_tcp_cli.test.ts`, `playdatetech.functional.test.ts`, `relay_and_cli_coverage.test.ts` | Pass |

---

## 5. Security & Adversarial Verification Checklist

- [x] **No hop reads plaintext or route metadata:** Verified raw intercepted envelopes carry sealed `senderId`/`recipientId`, empty `hopPath: []`, unique per-hop `messageId`, and contain neither plaintext nor sender/recipient DIDs.
- [x] **Authenticated onion & Double Ratchet PCS:** Verified forged/unsigned `senderDID` onion packets are rejected, and MitM DH-header tampering or low-order X25519 injection is rejected without mutating ratchet state.
- [x] **Replay, skew, SSRF & un-revocation defense:** Verified duplicate `messageId`, stale timestamps, private/loopback/redirect SSRF targets, and cross-issuer revocation overwrites are blocked.
- [x] **Signature tampering & PoW enforcement:** Verified tampered envelopes, VCs, VPs, audit logs, name records, gateway caches, backpressure signals, relay reservations, and PoW nonces are rejected.
- [x] **TCP socket authentication & resource bounds:** Verified live `TcpMeshPeer` rejects unauthenticated non-hello frames, malformed JSON, invalid challenge nonces, and oversize frames (`maxLineBytes`).
- [x] **Route poisoning & eclipse resistance:** Verified compromised routers are excluded (`trust <= 10`) and eclipse checks enforce `>= 3` disjoint paths.
- [x] **Storage encryption & corruption safety:** Verified raw vault records exclude plaintext, corrupt JSON arrays/structures trigger `.corrupt` backup creation + error, and malformed AES records throw cleanly.

---

## 6. Field & Hardware Validation Plan (Manual Next Stage)

| Test ID | Scenario | Prerequisites | Pass Criterion |
|---|---|---|---|
| **FIELD-01** | Cross-NAT Relay Connection | VPS running libp2p circuit relay; 2 devices on separate WiFi/cellular networks | Direct WebRTC connection established <= 5s; bidirectional E2E messages delivered |
| **FIELD-02** | Relay Failover Under Load | 2 active relay nodes, 2 client devices | Stopping primary relay causes clients to switch to secondary relay automatically |
| **FIELD-03** | Mobile WiFi Direct / BLE Radio | Downstream Capacitor radio plugin on 2+ Android devices (WiFi/BT on, cell off) | Small payloads (`<= 10 KB`) route over BLE; large payloads route over WiFi Direct |
| **FIELD-04** | Multi-Hop Physical Range Test | 3 phones spaced so A cannot reach C directly; B acts as relay | Message hops `A -> B -> C` offline; B cannot inspect content |
| **FIELD-05** | LoRa Long-Range UART Test | 2 USB-LoRa hardware bridges via downstream `LoRaSerialRadioDriver` | Encrypted frames delivered across multi-kilometer rural/disaster range |

---

## 7. Release Exit Criteria

- [x] `npm run type-check` exits `0`
- [x] `npm run build` exits `0` (emitting clean ESM + `dist/cli.js` + `.d.ts`)
- [x] `npm run test:coverage` exits `0` (`19/19` test files, `141/141` tests passing; `>= 95%` on Statements, Branches, Functions, and Lines)
- [x] `npm pack --dry-run` verifies `dist/` ESM + CLI + `.d.ts` files are packaged cleanly without dev/test/archive files
- [x] Markdown documentation synchronized in `docs/` (`MASTER_TEST_PLAN.md`, `TEST_REPORT.md`, `SECURITY.md`, `PROTOCOL.md`, `DESCRIPTION.md`, `FEATURES.md`, `DEPLOYMENT_PLAN.md`, `API.md`)
- [ ] Physical field milestone (`FIELD-01`–`FIELD-05`) tracked post-SDK release
