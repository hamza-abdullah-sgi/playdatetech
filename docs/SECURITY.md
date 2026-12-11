# PlayDateTech Security Model (`@playdatetech/core` v1.2.1)

PlayDateTech is built on a **Device-as-Authority** security model: trust never depends on a centralized server, identity provider, or global blockchain ledger. Every guarantee is enforced through local key custody, authenticated end-to-end cryptography, and offline-verifiable signatures.

---

## 1. Cryptographic Stack

| Purpose | Algorithm / Standard | Implementation |
|---|---|---|
| Identity & Social Recovery *(v1.2.1)* | Ed25519 / W3C `did:key` (`0xed01` + `base58btc`), domain-separated key rotation proofs, consistent `importIdentity`, & GF(256) M-of-N Shamir bundles with SHA-512 share commitments | `identity.ts`, `encryption.ts`, `socialRecovery.ts` |
| Pairwise End-to-End Encryption *(v1.2.1)* | X25519 (RFC 7748 birational derivation + contributory low-order point rejection) + `XSalsa20-Poly1305` (TweetNaCl) | `src/primitives/encryption.ts`, `identity.ts` |
| Double-Ratchet Session (FS + PCS) *(v1.2.1)* | Signal-style ephemeral X25519 DH root ratcheting (per-turn + periodic) + HMAC-SHA256 directional chain KDF + full header-bound AEAD keys + low-order point rejection + bounded `skippedKeys` | `src/primitives/ratchet.ts` |
| Group Channel Encryption *(v1.2.1)* | Per-member ephemeral X25519 sealed 32-byte symmetric keys + structurally validated Ed25519-signed `GroupCharter` & epoch rotation | `src/primitives/groupEncryption.ts` |
| Authenticated Onion Routing & Padding *(v1.2.1)* | Sender-signed innermost X25519 sealed box + compact binary hop layers (`~117 B/hop`) + sealed outer routing metadata + `[256..49152]` fixed-bucket padding | `onionEncryption.ts`, `padding.ts`, `hopRouter.ts` |
| Large Payload Integrity *(v1.2.1)* | `<= 48 KB` chunk framing + bounded `ChunkReassembler` + full-payload SHA-256 verification before local delivery | `src/mesh/chunking.ts` |
| Credentials, Presentations & Revocation *(v1.2.1)* | Custom canonical-JSON W3C VC profile (`Ed25519Signature2020`, signing `proofOptions`), salted selective disclosure, challenge+domain VPs, numeric predicates, & composite-keyed `(issuer, credentialId)` `RevocationRegistry` | `src/primitives/credentials.ts` |
| Storage at Rest & Custody *(v1.2.1)* | PBKDF2-SHA256 (`100,000` default iterations persisted with random 16-byte salt) + AES-256-GCM with key-bound AAD (`pdt-vault-v1:<key>`), mutex-serialized `FileStorageBackend` (`0o600`), & `PlayDateNode.exportEncryptedSnapshot` | `src/primitives/encryptedStorage.ts`, `storageBackends.ts`, `playDateNode.ts` |
| Audit Trail & Signed Snapshots *(v1.2.1)* | Serialized SHA-256 Hash Chain (`64`-zero genesis) + Ed25519 signatures validated on `verifyChain()` / `importEntries()` + DID-signed `PlayDateNodeSnapshot` | `src/primitives/auditLog.ts`, `src/playDateNode.ts` |
| Sybil Resistance | SHA-256 Proof-of-Work (`4` leading hex zeros on signed DID registration) | `src/mesh/security/sybilDefense.ts` |

---

## 2. Mesh & Application Threat Model

| Threat Vector | Defense Implemented |
|---|---|
| **Payload eavesdropping & metadata correlation by hops** | Authenticated E2E onion layers + sealed outer envelope (`senderId: 'onion-sealed'`, `recipientId: 'onion-sealed'`, `hopPath: []`) + fresh per-hop `messageId` rotation on every hop. |
| **Sender impersonation inside onion layers** *(v1.2.1)* | Innermost onion layer signs `{ domain, senderDID, recipientDID, messageId, reversePath, payloadHash }` with the sender's Ed25519 key; `unwrapOnionLayer` & `HopRouter` reject unsigned or mismatched packets. |
| **DH header MitM & low-order X25519 PCS bypass** *(v1.2.1)* | `ForwardSecretSession` binds the entire canonical header (`dhPublicKey`, `dhAcked`, `dhEpoch`, `prevChainLen`, `step`, DIDs) into each message's AEAD key and rejects any low-order/all-zero X25519 point (`safeX25519Before`). |
| **Unauthorized credential un-revocation** *(v1.2.1)* | `RevocationRegistry` composite-keys entries by `(issuer, credentialId)` so a third party cannot overwrite a legitimate issuer's revocation record. |
| **Evicted group member access** | `rotateGroupCharter()` increments `epoch`, generates a fresh 32-byte key, and excludes removed DIDs from `wrappedKeys`; `verifyGroupCharter` validates integer epoch and member/key parity. |
| **Personal attribute over-sharing & VP cross-domain replay** *(v1.2.1)* | `issueSelectiveCredential()` proves selected claims via canonical salted SHA-256 commitments; `verifyVerifiablePresentation()` validates holder signature, challenge, `expectedDomain`, timestamp freshness, and non-empty VC list. |
| **Vault ciphertext key-swapping** *(v1.2.1)* | `EncryptedLocalStorage` binds the storage key into AES-256-GCM `additionalData` (`pdt-vault-v1:<key>`) and protects the internal salt record from overwrite/deletion. |
| **Dishonest social-recovery guardian share** *(v1.2.1)* | `createSocialRecoveryBundle()` signs per-share SHA-512 commitments (`shareHash`); `verifyGuardianShare()` and `recoverIdentityFromShares()` filter out tampered shares. |
| **Traffic size fingerprinting on hops** | `padToBucket()` / `unpadFromBucket()` normalize payloads into fixed buckets (`256 B`..`49,152 B`). |
| **Replay, clock-skew & TTL amplification attacks** *(v1.2.1)* | `HopRouter` enforces 60s `messageId` replay caches aligned with `[-60s, +5m]` envelope timestamps and `payloadSize` parity; `PathDiscovery` signs `maxTtl`, enforces freshness, and validates response endpoints; `TopicMesh` caps TTL (`<= 10`); `TopologyManager` and `AdaptiveRouter` reject stale/out-of-order timestamps. |
| **Forged delivery ACKs & tampered chunks** *(v1.2.1)* | Recipients issue Ed25519-signed `DeliveryConfirmation` receipts reverse-routed hop-by-hop; senders verify `confirmation.recipientDID` against the intended recipient for `messageId`. `ChunkReassembler` bounds pending transfers and verifies `fullSha256`. |
| **Route poisoning & eclipse attacks** *(v1.2.1)* | `TrustScoreManager` permanently bans poisoned routers (`score = 0`, `poisoned = true`); `AdaptiveRouter.hasEclipseResistance()` runs exact Edmonds-Karp max-flow over trusted reachable nodes for `>= 3` disjoint paths. |
| **Sybil identity & relay abuse** *(v1.2.1)* | `mineDIDRegistration()` / `verifyDIDRegistration()` enforce 4-zero DID PoW; `RelayServer` enforces active signed reservations inside `acceptConnection()`, rejects negative byte transfers, and signs `RelayAnnouncement`s; `RelayDiscovery` probes latency locally. |
| **`.playdate` name hijacking & revocation resurrection** *(v1.2.1)* | `NameRegistry` validates label syntax, transfer DID/TTL, and sets revoke tombstone TTL to cover full remaining registration lifetime; `GossipNamingDHT` anchors fresh records before older competing records. |
| **Gateway SSRF, redirect bypass & OOM** *(v1.2.1)* | `FetchInternetForwarder` blocks private/loopback/link-local/metadata IPs by default, sets `redirect: 'error'`, enforces optional origin allowlists and timeouts, and stream-aborts bodies exceeding `maxResponseBytes`. |
| **TCP socket exhaustion & CLI secret exposure** *(v1.2.1)* | `TcpMeshPeer` enforces mutual Ed25519 challenge-response, self-connect rejection, handshake timeouts, `maxConnections`, `maxLineBytes`, and serialized frame queuing; `cli.ts` supports `@file` and `-` (stdin) so private keys and Shamir secrets stay out of argv/shell history. |

---

## 3. Explicit Security & Platform Boundaries

- **Key custody & OS memory:** Private keys and unlocked vaults reside in application/JS memory while active; physical device root compromise or OS memory dumping is outside protocol scope.
- **Traffic timing correlation & plaintext TCP transport:** `TcpMeshPeer` authenticates links via Ed25519 challenge-response and carries onion-encrypted payloads, but control frames over raw `node:net` TCP are not wrapped in TLS (deploy over TLS/WireGuard on untrusted WANs); constant-rate mixnet cover traffic is out of scope.
- **W3C VC & Selective Disclosure profile:** Credentials use deterministic `canonicalJson` rather than JSON-LD URDNA2015 canonicalization, and `issueSelectiveCredential` keeps claim key names visible in `claimCommitments` (values are salted SHA-256 hashes); `issueNumericPredicate` is an issuer-signed threshold attestation rather than a zero-knowledge range proof.
- **PoW Sybil deterrence vs. GPU farms:** Default difficulty (`4` leading hex zeros) prevents casual identity spam while staying mobile-friendly rather than serving as heavy state-scale consensus resistance.
- **Layer 7 physical radios & live relay transport:** `WiFiDirectTransport`, `BluetoothTransport`, `LoRaTransport`, and `WebRTCTransport` are pure-TypeScript `RadioDriver` adapters, and `src/relay/` is the protocol policy/state layer; production deployments must attach native OS radio drivers and a concrete libp2p/WebRTC/TCP circuit-relay transport.
