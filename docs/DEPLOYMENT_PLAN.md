# PlayDateTech Deployment Plan (`@playdatetech/core` v1.2.1)

This plan defines:
1. **Single-Device Installation Procedure** for installing, configuring, and running **PlayDateTech** (`@playdatetech/core` v1.2.1) on a device.
2. **1,000,000-Device Scaling & Rollout Strategy** across zero-server edge custody, self-scaling volunteer relays, geo-sharded DHT bootstraps, PoW Sybil admission, and density-first rollouts.

> **Architecture Boundary Note:** `@playdatetech/core` implements the complete pure-TypeScript protocol stack, cryptographic primitives, policy/state managers (`src/relay/`, Layers 1–7), software local bus (`BroadcastChannelTransport`), and live Node.js TCP mesh adapter (`TcpMeshPeer`). Executing Phases 1–4 across cross-NAT WANs and physical mobile radios requires attaching concrete host runtime transports (libp2p/WebRTC/TLS relay transport + native mobile `RadioDriver` implementations for WiFi Direct, BLE, and LoRa).

---

## Part 1 — Installing PlayDateTech on a Device

**PlayDateTech** (`@playdatetech/core` v1.2.1) is a zero-server decentralized trust and full mesh protocol distributed as native Node.js ESM, browser ESM, TypeScript declarations, and a standalone CLI binary (`dist/cli.js`).

### Option A: Quick Install on a Single Device (CLI & Node.js Runtime)

1. **Prerequisites:** Node.js `v20+` (verified on `v22.22.1`) with built-in Web Crypto (`crypto.subtle`) and zero external databases.
2. **Install & Build `@playdatetech/core`:**
   ```bash
   cd C:\Users\teach\Projects\PlayDateTech
   npm install
   npm run type-check   # Strict TypeScript check (0 errors)
   npm run build        # Emits dist/index.js, dist/cli.js, and dist/index.d.ts
   ```
3. **Provision On-Device Identity & PoW Admission (Offline, Keeping Secrets Out of Shell History):**
   ```bash
   # Generate W3C did:key (Ed25519 + derived X25519 keys) to a protected file
   node dist/cli.js identity create > identity.json

   # Mine 4-leading-zero SHA-256 Sybil PoW proof for that existing identity via @file
   node dist/cli.js pow mine 4 @identity.json > pow-registration.json
   ```
4. **Initialize Durable Encrypted Custody & `PlayDateNode`:**
   - **Desktop / Edge Linux / Server Node:** Wire `FileStorageBackend('./vault.json')` (atomic `0o600` writes) into `PlayDateNode` alongside `TcpMeshPeer` (wrapped in TLS/WireGuard on untrusted WANs) and `GossipNamingDHT` for `.playdate` name replication. Use `exportEncryptedSnapshot(passphrase)` for encrypted backups.
   - **Verification & Key Recovery:** Run `node dist/cli.js vectors` for interop checks, `node dist/cli.js recovery split @secret.b64 5 3` / `combine @shares.json` for M-of-N guardian key shares, and `node dist/cli.js benchmark` for device throughput.
   - **Browser / Progressive Web Device:** Wire `IndexedDBStorageBackend()` + `BroadcastChannelTransport` for multi-tab local mesh sync with zero radio hardware.
   - **Mobile / Embedded Radio Device (Hardware Integration Tier):** Attach native Bluetooth 5, WiFi Direct, WebRTC, or LoRa bindings to Layer 7 `RadioDriver` in `TransportManager`.

---

## Part 2 — Strategy to Deploy PlayDateTech to 1,000,000 Devices

Traditional architectures collapse at 1,000,000 devices when centralized auth servers, databases, and TURN media clusters saturate. PlayDateTech avoids central user databases altogether—every device holds its own DID keys, vault, CRDT state, and audit chain. Scaling to 1M devices solves **four real peer-network engineering bottlenecks**:

1. **Bootstrap Discovery Floods on Cold Start**
2. **Cross-NAT Circuit Relay Capacity (`50` conns / node ceiling)**
3. **Overlay Congestion, Route Poisoning & Sybil Floods**
4. **Local Peer Density Across Geographic Regions**

---

### Strategy Architecture (`0 → 1,000,000` Devices)

#### 1. Self-Scaling Volunteer Relay Pyramid (`/playdate/relay/1.0.0`)
- **Constraint:** Battery/NAT-constrained mobile devices cannot open inbound sockets, while desktop/plugged-in devices run `RelayServer` capped safely at **`50` concurrent connections, `25` reservations, `120s` duration, `32 KB` limit** with `requireSignedReservations: true`.
- **Scaling Math:** Because capability detection (`canRunRelayServer()` with an inbound AutoNAT dial-back probe) promotes plugged-in, publicly reachable devices to **Relay Server Mode**, even a **5%–10% desktop/always-on mix across 1,000,000 devices yields 50,000–100,000 volunteer relays = 2.5M–5M relay slots**—scaling capacity linearly without dedicated central relay farms.
- **Abuse & Latency Controls:** `RelayDiscovery` verifies signed `RelayAnnouncement`s, probes latency locally (`measureLatency`), caches lists for `5 minutes`, and enforces local DID blacklisting.

#### 2. Geo-Sharded Anycast Bootstraps + Warm Peer Caching
- **Cold-Start Storm Defense:** Replace development single-node `VITE_P2P_CIRCUIT_RELAYS` lists with **Geo-DNS / Anycast Bootstrap Clusters** across 3+ regions (`Americas`, `EMEA`, `APAC`) managed by `BootstrapRelayManager`.
- **Zero-Bootstrap Warm Opens:** Persist healthy neighbor records (`TopologyManager.exportState()`) inside `PlayDateNode.exportEncryptedSnapshot()` across restarts so returning devices dial remembered peers directly (`0` bootstrap hits on warm boot).

#### 3. Protocol Admission Security & Congestion Shedding at Scale
- **Sybil Resistance (`/playdate/trust/1.0.0`):** Require SHA-256 `PROOF_OF_WORK_DIFFICULTY = 4` leading hex zeros via `mineDIDRegistration()` / `verifyDIDRegistration()` on mesh admission and `RelayServer.reserveWithProof()`.
- **Load & Poisoning Isolation:** `LoadManager` enforces per-node forwarding limits and emits signed monotonic `BackpressureSignal` alerts at `>= 80%` load; `TrustScoreManager` permanently bans poisoned routers (`score = 0`); `AdaptiveRouter.hasEclipseResistance()` verifies `>= 3` trusted node-disjoint paths via Edmonds-Karp max-flow; `FetchInternetForwarder` blocks SSRF/private IPs and 3xx redirects with streaming byte caps.
- **Large Transfers & Offline Delivery Guarantees:** `MeshNode.sendLarge()` splits payloads `> 64 KB` into `<= 48 KB` SHA-256-verified chunks with hop-by-hop reverse-routed signed `DeliveryConfirmation` ACKs and policy-gated `epidemicFallback` carry-forward (`MessageStore` `100` msgs / `24h` TTL).

#### 4. Phased Density-First Rollout (`1,000 → 1,000,000` Devices)

| Phase | Scale Target | Network & Relay Topology | Promotion Gate |
|---|---|---|---|
| **Phase 1: Seed Mesh** | `1,000` devices | Regional bootstrap relays + concrete libp2p/TLS relay transport + automated SDK verification (`19/19` suites, `141/141` tests) | Execute `FIELD-01` & `FIELD-02` (cross-NAT relay & failover); verify `>= 95%` first-hop connect rate |
| **Phase 2: Metro Density** | `10K – 50K` devices | 2+ regional bootstrap clusters + signed volunteer relay contribution + `.playdate` DHT | Volunteer desktop relay ratio `>= 5%`; warm `.playdate` lookup `< 2s`; `FIELD-03`–`FIELD-05` radio handoffs passed |
| **Phase 3: Multi-Region Mesh** | `250,000` devices | Multi-region Anycast bootstraps + SSRF-hardened gateway bridge pool + epidemic ferrying | Zero congestion collapse under bursts; trust exclusion & Sybil PoW verified under simulated spam load |
| **Phase 4: 1M Fleet Scale** | `1,000,000` devices | Auto-scaling geo bootstraps + `50K+` volunteer relays (`2.5M–5M` slots) + encrypted snapshots | `>= 90%` traffic carried peer-to-peer; bounded flash/RAM overhead; reversible SemVer protocol upgrades |

---

## Pre-Deployment Checklist

- [ ] Verify `@playdatetech/core` v1.2.1 gate: `npm run type-check`, `npm run build`, `node dist/cli.js --help`, `npm pack --dry-run`, and `npm run test:coverage` (`19/19` suites, `141/141` tests, `>= 95%` on all 4 metrics, exit `0`).
- [ ] Attach concrete libp2p/WebRTC/TLS relay transport and AutoNAT dial-back probe to `src/relay/` and wrap `TcpMeshPeer` links in TLS/WireGuard on untrusted networks.
- [ ] Configure Geo-DNS/Anycast bootstrap multiaddrs in `BootstrapRelayManager` (`VITE_P2P_CIRCUIT_RELAYS`).
- [ ] Enforce 4-zero DID PoW admission (`requirePoW: true`), `requireSignedReservations: true`, `requireSignedAnnouncements: true`, and `FetchInternetForwarder` `allowedOrigins`.
- [ ] Complete physical radio & live NAT field validation (`FIELD-01`–`FIELD-05` in [MASTER_TEST_PLAN.md](MASTER_TEST_PLAN.md)).
