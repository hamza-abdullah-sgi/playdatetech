# PlayDateTech API Reference (`@playdatetech/core` v1.2.1)

All protocol modules are exported from `@playdatetech/core` (`src/index.ts`), plus the standalone CLI (`dist/cli.js`).

## 1. Identity, Verifiable Credentials, Revocation & Selective Disclosure

```ts
import {
  createIdentity,
  exportIdentity,
  importIdentity,
  createKeyRotationProof,
  verifyKeyRotationProof,
  issueVerifiableCredential,
  verifyVerifiableCredential,
  issueSelectiveCredential,
  deriveDisclosedCredential,
  verifyDisclosedCredential,
  RevocationRegistry,
  createRevocationEntry,
} from '@playdatetech/core';

const issuer = createIdentity();
const holder = createIdentity();

const vc = issueVerifiableCredential({
  issuer,
  subjectDID: holder.did,
  types: ['VerifiedMemberCredential'],
  claims: { role: 'clinician' },
  expiresInMs: 86_400_000,
});

const registry = new RevocationRegistry();
const { valid } = verifyVerifiableCredential(vc, Date.now(), registry);

// Salted selective disclosure (reveal only chosen attributes offline)
const sdvc = await issueSelectiveCredential({
  issuer,
  subjectDID: holder.did,
  claims: { ageOver18: true, nationalId: 'PRIVATE-991' },
});
const partial = deriveDisclosedCredential(sdvc, ['ageOver18']);
const check = await verifyDisclosedCredential(partial, Date.now(), registry);
// check.claims === { ageOver18: true }

// Offline revocation
registry.revoke(createRevocationEntry(issuer, vc.id, 'key rotated'));
```

## 2. E2E Encryption, Forward-Secret Ratchet, Group Channels & CRDT Sync

```ts
import {
  encryptTextForDID,
  decryptTextFromDID,
  ForwardSecretSession,
  createGroupCharter,
  rotateGroupCharter,
  encryptGroupMessage,
  decryptGroupMessage,
  CRDTSyncDoc,
} from '@playdatetech/core';

// Pairwise XSalsa20-Poly1305
const encrypted = encryptTextForDID('Private note', holder.did, issuer.boxSecretKey);
const plaintext = decryptTextFromDID(encrypted, issuer.did, holder.boxSecretKey);

// Forward-secret bilateral ratchet (v1.1.0)
const senderSession = await ForwardSecretSession.create(issuer, holder.did);
const receiverSession = await ForwardSecretSession.create(holder, issuer.did);
const pkt = await senderSession.encrypt(new TextEncoder().encode('Burn after reading'));
const plainBytes = await receiverSession.decrypt(pkt);

// Group channel with epoch key rotation (v1.1.0)
const { charter, groupKey } = createGroupCharter(issuer, 'team-alpha', [holder.did]);
const groupCipher = encryptGroupMessage(charter, groupKey, issuer, new TextEncoder().encode('Epoch 1'));
const epoch2 = rotateGroupCharter(charter, issuer, []); // excludes holder in epoch 2

// Offline conflict-free CRDT state
const docA = new CRDTSyncDoc(issuer.did);
const docB = new CRDTSyncDoc(holder.did);
docA.set('status', 'confirmed');
docB.loadAndMerge(docA.save());
```

## 3. Encrypted Custody (`File` / `IndexedDB` / `Memory`) & Tamper-Evident Audit Log

```ts
import { EncryptedLocalStorage, FileStorageBackend, TamperEvidentAuditLog } from '@playdatetech/core';

const storage = new EncryptedLocalStorage(new FileStorageBackend('./vault.json'));
await storage.unlock(issuer.edSecretKey);
await storage.set('record:1', { patientId: 'P-100' });

const audit = new TamperEvidentAuditLog();
await audit.append(issuer, 'RECORD_SAVED', { id: 'record:1' });
const chainOk = await audit.verifyChain(); // { valid: true }
const exported = audit.exportEntries();
```

## 4. Relay Contribution Layer

```ts
import { initRelayContribution } from '@playdatetech/core';

const relayState = await initRelayContribution(issuer.did, {
  multiaddr: '/ip4/203.0.113.10/tcp/4001/p2p/QmNode',
  dht: myRelayDHTAdapter,
});
// relayState.mode === 'server' | 'client'
```

## 5. Multi-Hop Mesh Relay, Chunking (`>64 KB`), ACKs & Epidemic Carry-Forward

```ts
import { VirtualMeshNetwork, createIdentity } from '@playdatetech/core';

const net = new VirtualMeshNetwork();
const A = net.createNode(createIdentity());
const B = net.createNode(createIdentity());
const C = net.createNode(createIdentity());

net.connect(A.identity.did, B.identity.did, 10);
net.connect(B.identity.did, C.identity.did, 15);

A.onAck((ack) => console.log('Confirmed:', ack.messageId, 'by', ack.recipientDID));
C.onMessage((senderDID, payload) => console.log(senderDID, payload.length));

await A.send(new TextEncoder().encode('Hello over mesh'), C.identity.did);
await A.sendLarge(new Uint8Array(120_000), C.identity.did); // auto-chunked + SHA-256 verified
```

## 6. Unified `PlayDateNode` Coordinator (`v1.1.0`)

```ts
import { PlayDateNode, VirtualMeshNetwork, MemoryNamingDHT } from '@playdatetech/core';

const net = new VirtualMeshNetwork();
const namingDHT = new MemoryNamingDHT();
const alice = new PlayDateNode({ meshNetwork: net, namingDHT });
const bob = new PlayDateNode({ meshNetwork: net, namingDHT });
net.connect(alice.identity.did, bob.identity.did, 8);

await alice.unlockVault();
await alice.mineAdmissionPoW(2);
await bob.registerName('bob.playdate');
await alice.sendToName('bob.playdate', 'Hello via PlayDateNode');

const snap = alice.exportSnapshot(); // DID-signed snapshot
const restored = await PlayDateNode.fromSnapshot(snap, { meshNetwork: net, namingDHT });

// Encrypted at-rest snapshot (hides private keys with PBKDF2 + AES-256-GCM)
const encSnap = await alice.exportEncryptedSnapshot('strong-passphrase');
const restoredEnc = await PlayDateNode.fromEncryptedSnapshot(encSnap, 'strong-passphrase', {
  meshNetwork: net,
  namingDHT,
});
```

## 7. Full Mesh Layers 2–7 & CLI

- **Naming (`v1.2.0` gossip + transfers/revocations):** `NameRegistry` (`register`, `transferName`, `revokeName`), `NameResolver`, `GossipNamingDHT`, `MemoryNamingDHT`
- **Social Key Recovery (`v1.2.0`):** `splitSecretShamir`, `combineSharesShamir`, `createSocialRecoveryBundle`, `unwrapGuardianShare`, `recoverIdentityFromShares`
- **Extended CRDTs & Delta Sync (`v1.2.0`):** `CRDTSyncDoc.diffSince()`, `CRDTSet`, `CRDTCounter`, `CRDTList`
- **Verifiable Presentations & Predicates (`v1.2.0`):** `createVerifiablePresentation`, `verifyVerifiablePresentation`, `issueNumericPredicate`, `verifyNumericPredicate`
- **Topology & State Snapshots:** `TopologyManager`, `NeighborAnnouncer`, `MessageStore` (`exportState`/`importState`)
- **Congestion, Padding, Pub/Sub & Caps (`v1.2.0`):** `LoadManager`, `AdaptiveRouter`, `padToBucket`, `unpadFromBucket`, `TopicMesh`, `createCapabilityAd`, `negotiateCapabilities`
- **Security & Interop Vectors:** `TrustScoreManager`, `mineDIDRegistration`, `verifyDIDRegistration`, `generateTestVectors`
- **Gateway:** `GatewayManager`, `InternetBridge`, `FetchInternetForwarder`, `createGatewayAnnouncement`, `verifySignedCachedContent`
- **Transports & Live Links (`v1.2.0`):** `TransportManager`, `WiFiDirectTransport`, `BluetoothTransport`, `LoRaTransport`, `WebRTCTransport`, `BroadcastChannelTransport`, `MemoryBroadcastBus`, `TcpMeshPeer`
- **CLI (`dist/cli.js`, supports `@filepath` or `-` stdin for secrets):** `playdate identity create`, `playdate pow mine [difficulty] [identity|@file|-]`, `playdate vc issue`, `playdate vc verify`, `playdate audit verify`, `playdate recovery split/combine`, `playdate vectors`, `playdate benchmark`
