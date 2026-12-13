# PlayDateTech (`@playdatetech/core`)

**Blockchain without the blockchain.** A standalone, zero-server decentralized trust and full mesh protocol written in strict TypeScript.

Website & Live Interactive Playground: [playdatetech.tech](https://playdatetech.tech) · License: [MIT](LICENSE) · Version: `1.2.1`

This repository is the protocol/SDK layer, deliberately separated from consumer applications. Any application (family scheduling, healthcare, civil infrastructure, journalism, offline messaging) can import `@playdatetech/core`.

## Documentation
- [Comprehensive Description](docs/DESCRIPTION.md) ([PDF](docs/PlayDateTech_Description.pdf)) — Full overview of the PlayDateTech protocol, architecture, use cases, and status
- [Complete Feature List](docs/FEATURES.md) — Categorized inventory of every capability in `@playdatetech/core` v1.2.1
- [Comprehensive How-To Guide (PDF)](docs/PlayDateTech_How_To_Guide.pdf) — No-UI headless mental model (SDK vs CLI), step-by-step setup & complete module how-to manual
- [User Guide & Tutorial v1.2.0 (PDF)](docs/PlayDateTech_User_Guide_and_Tutorial_v1.2.0.pdf) — Hands-on tutorial, API guide, and 19 complete real-world use cases & user journeys covering every feature
- [Protocol Specification](docs/PROTOCOL.md) — All 10 protocol IDs, envelope formats, TTLs, limits, and transport priority rules
- [API Reference](docs/API.md) — TypeScript & CLI usage examples for every layer
- [Security Model](docs/SECURITY.md) — Cryptographic stack, mesh threat model, and platform boundaries
- [Master Test Plan](docs/MASTER_TEST_PLAN.md) — Test strategy, traceability matrix, security checklist, and field validation plan
- [Test Report](docs/TEST_REPORT.md) — Latest verified execution summary, per-suite results, and V8 coverage report (`141/141` passing across 19 suites; `98.92%` statements/lines, `98.27%` functions, `95.37%` branches)
- [Deployment Plan](docs/DEPLOYMENT_PLAN.md) ([PDF](docs/PlayDateTech_Deployment_Plan.pdf)) — Single-device install procedure and 1,000,000-device rollout strategy
- [Changelog](CHANGELOG.md) — Release history

## Protocol Stack

| Layer | Protocol ID | Modules |
|---|---|---|
| **Core Primitives** | W3C DID 1.0 / VC / VP / CRDT | `identity.ts`, `socialRecovery.ts`, `encryption.ts`, `ratchet.ts`, `groupEncryption.ts`, `crdtSync.ts`, `crdtExtensions.ts`, `encryptedStorage.ts`, `storageBackends.ts`, `auditLog.ts`, `credentials.ts` |
| **Relay Contribution** | `/playdate/relay/1.0.0` | `capabilityDetection.ts`, `relayServer.ts`, `relayDiscovery.ts`, `relayContribution.ts`, `bootstrapRelay.ts` |
| **Layer 1: Multi-Hop Mesh** | `/playdate/mesh/1.0.0`, `/pubsub/1.0.0`, `/caps/1.0.0` | `onionEncryption.ts`, `padding.ts`, `chunking.ts`, `pathDiscovery.ts`, `hopRouter.ts`, `messageStore.ts`, `meshNode.ts`, `pubsub.ts`, `capabilities.ts` |
| **Layer 2: Distributed Naming** | `/playdate/naming/1.0.0` | `nameRegistry.ts`, `nameResolver.ts`, `gossipDht.ts` (`.playdate` namespace, transfers, revocations & gossip DHT) |
| **Layer 3: Topology** | `/playdate/topology/1.0.0` | `topologyManager.ts`, `neighborAnnouncer.ts` |
| **Layer 4: Congestion Control** | `/playdate/congestion/1.0.0` | `loadManager.ts`, `adaptiveRouter.ts` |
| **Layer 5: Mesh Security** | `/playdate/trust/1.0.0` | `trustScoreManager.ts`, `sybilDefense.ts` (4-zero DID Proof of Work) |
| **Layer 6: Gateway Protocol** | `/playdate/gateway/1.0.0` | `gatewayManager.ts`, `internetBridge.ts`, `fetchForwarder.ts` |
| **Layer 7: Transports & Links** | `/playdate/transport/1.0.0` | `transportManager.ts`, `transportManagerLinkAdapter.ts`, `wifiDirectTransport.ts`, `bluetoothTransport.ts`, `loraTransport.ts`, `webrtcTransport.ts`, `broadcastChannelTransport.ts`, `tcpMeshLink.ts` |
| **Coordinator, Vectors & CLI** | SDK Root | `playDateNode.ts` (`PlayDateNode`), `vectors.ts`, `cli.ts` (`npx playdate`) |

## Commands

```bash
npm install
npm run type-check     # Strict TypeScript check (0 errors)
npm test               # Full Vitest suite (19 files / 141 tests)
npm run test:coverage  # Full suite + V8 coverage gate (>= 95% stmts/branches/funcs/lines)
npm run build          # Build dist/ ESM, CLI (dist/cli.js), and .d.ts types
```

## Security & Contributing

- Security model & disclosure policy: [SECURITY.md](SECURITY.md) and [docs/SECURITY.md](docs/SECURITY.md)
- Contribution guide: [CONTRIBUTING.md](CONTRIBUTING.md)

## License

Copyright Hamza Abdullah - WNCDS Intelligence 2026 · Released under the [MIT License](LICENSE).
