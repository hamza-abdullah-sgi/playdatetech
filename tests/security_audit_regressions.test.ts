import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import net from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import {
  AdaptiveRouter,
  BroadcastChannelTransport,
  buildOnionPacket,
  canonicalJson,
  ChunkReassembler,
  combineSharesShamir,
  createCapabilityAd,
  createGatewayAnnouncement,
  createGroupCharter,
  createIdentity,
  createKeyRotationProof,
  createRelayReservation,
  createRevocationEntry,
  createSocialRecoveryBundle,
  createVerifiablePresentation,
  CRDTCounter,
  CRDTList,
  CRDTSet,
  CRDTSyncDoc,
  decryptBytes,
  defaultCheckPublicReachability,
  ed25519PublicToX25519,
  encryptBytes,
  EncryptedLocalStorage,
  exportIdentity,
  FetchInternetForwarder,
  FileStorageBackend,
  ForwardSecretSession,
  GatewayManager,
  GossipNamingDHT,
  HopRouter,
  importIdentity,
  IndexedDBStorageBackend,
  initRelayContribution,
  InternetBridge,
  isPrivateOrLoopbackHost,
  issueNumericPredicate,
  issueVerifiableCredential,
  LoadManager,
  MAX_PUBSUB_TTL,
  MemoryBroadcastBus,
  MemoryGatewayDHT,
  MemoryNamingDHT,
  MemoryStorageBackend,
  MeshNode,
  MessageStore,
  mineDIDRegistration,
  NameRegistry,
  NameResolver,
  negotiateCapabilities,
  NeighborAnnouncer,
  openSealedBox,
  PathDiscovery,
  PLAYDATE_RELAY_NAMESPACE,
  PlayDateNode,
  PROTOCOL_IDS,
  recoverIdentityFromShares,
  RelayDiscovery,
  RevocationRegistry,
  safeX25519Before,
  sealBox,
  signObject,
  signRelayAnnouncement,
  splitPayloadIntoChunks,
  TamperEvidentAuditLog,
  TcpMeshPeer,
  TopicMesh,
  TopologyManager,
  TransportManager,
  TransportManagerLinkAdapter,
  TrustScoreManager,
  unwrapGuardianShare,
  unwrapOnionLayer,
  verifyDIDRegistration,
  verifyGroupCharter,
  verifyGuardianShare,
  verifyKeyRotationProof,
  verifyNameRecordSignature,
  verifyNumericPredicate,
  verifyObjectWithDID,
  verifyRelayAnnouncement,
  verifyVerifiableCredential,
  verifyVerifiablePresentation,
  VirtualMeshNetwork,
  type MinimalIDBFactory,
  type RelayAnnouncement,
  type RelayDHTAdapter,
} from '../src/index.js';
import { runCli } from '../src/cli.js';

describe('PlayDateTech v1.2.1 Security & Protocol Audit Regressions', () => {
  const tempDirs: string[] = [];
  const tcpPeers: TcpMeshPeer[] = [];

  afterEach(async () => {
    for (const d of tempDirs.splice(0)) {
      await rm(d, { recursive: true, force: true });
    }
    while (tcpPeers.length > 0) {
      await tcpPeers.pop()!.close().catch(() => {});
    }
  });

  it('Double Ratchet blocks unauthenticated dhPublicKey MitM & low-order X25519 injection, preserves prevSendChainLen, and caps skippedKeys', async () => {
    const alice = createIdentity();
    const bob = createIdentity();
    const mallory = createIdentity();

    await expect(ForwardSecretSession.create(alice, alice.did)).rejects.toThrow(/self DID/);

    const sA = await ForwardSecretSession.create(alice, bob.did, { maxSkip: 4, dhRatchetInterval: 2 });
    const sB = await ForwardSecretSession.create(bob, alice.did, { maxSkip: 4, dhRatchetInterval: 2 });

    const p0 = await sA.encrypt(new TextEncoder().encode('hello-epoch-0'));

    // MitM attempts to swap dhPublicKey on epoch 0 to Mallory's key or all-zero low-order point
    const zeroPub = Buffer.alloc(32, 0).toString('base64');
    expect(await sB.decrypt({ ...p0, dhPublicKey: zeroPub })).toBeNull();
    expect(sB.getDhRatchetStats().hasRemoteDhKey).toBe(false);

    const malloryPub = Buffer.from(mallory.boxPublicKey).toString('base64');
    expect(await sB.decrypt({ ...p0, dhPublicKey: malloryPub })).toBeNull();
    expect(sB.getDhRatchetStats().hasRemoteDhKey).toBe(false);

    // Legitimate packet still decrypts cleanly and installs Alice's authenticated ephemeral key
    expect(new TextDecoder().decode((await sB.decrypt(p0))!)).toBe('hello-epoch-0');
    expect(sB.getDhRatchetStats().hasRemoteDhKey).toBe(true);

    // Same-epoch packet header tamper is also rejected
    const p1 = await sA.encrypt(new TextEncoder().encode('same-epoch-msg'));
    expect(await sB.decrypt({ ...p1, dhPublicKey: malloryPub })).toBeNull();
    expect(new TextDecoder().decode((await sB.decrypt(p1))!)).toBe('same-epoch-msg');

    // Bob replies (epoch 1), Alice receives, then Alice snapshots after DH ratchet -> prevSendChainLen preserved
    const r0 = await sB.encrypt(new TextEncoder().encode('bob-turn-1'));
    expect(new TextDecoder().decode((await sA.decrypt(r0))!)).toBe('bob-turn-1');

    const aE1_0 = await sA.encrypt(new TextEncoder().encode('alice-e1-0'));
    const restoredA = ForwardSecretSession.importState(sA.exportState(), 4);
    const aE1_1 = await restoredA.encrypt(new TextEncoder().encode('alice-e1-1'));
    expect(aE1_1.prevChainLen).toBe(aE1_0.prevChainLen);
    expect(new TextDecoder().decode((await sB.decrypt(aE1_1))!)).toBe('alice-e1-1');
    expect(new TextDecoder().decode((await sB.decrypt(aE1_0))!)).toBe('alice-e1-0');
  });

  it('Identity, X25519 low-order checks, importIdentity consistency, key rotation & canonicalJson hardening', () => {
    const alice = createIdentity();
    const bob = createIdentity();

    // Reject degenerate Ed25519 public key y = 1 (identity point)
    const yEq1 = new Uint8Array(32);
    yEq1[0] = 1;
    expect(() => ed25519PublicToX25519(yEq1)).toThrow(/degenerate/i);

    // Reject low-order all-zero X25519 key in safeX25519Before, encryptBytes, decryptBytes, sealBox, openSealedBox
    const zero32 = new Uint8Array(32);
    expect(safeX25519Before(zero32, alice.boxSecretKey)).toBeNull();
    expect(safeX25519Before(new Uint8Array(16), alice.boxSecretKey)).toBeNull();
    expect(() => encryptBytes(new Uint8Array([1]), zero32, alice.boxSecretKey)).toThrow(/low-order/i);
    expect(() => sealBox(new Uint8Array([1]), zero32)).toThrow(/low-order/i);
    expect(decryptBytes({ ciphertext: 'AAAA', nonce: 'AAAA' }, zero32, alice.boxSecretKey)).toBeNull();
    expect(
      openSealedBox(
        { ephemeralPublicKey: Buffer.from(zero32).toString('base64'), ciphertext: 'AAAA', nonce: 'AAAA' },
        alice.boxSecretKey
      )
    ).toBeNull();

    // importIdentity catches mismatched edSecretKey, boxPublicKey, boxSecretKey, and bad key lengths
    const expA = exportIdentity(alice);
    const expB = exportIdentity(bob);
    expect(() => importIdentity({ ...expA, edSecretKey: expB.edSecretKey })).toThrow(/Ed25519 secret key/);
    expect(() => importIdentity({ ...expA, boxSecretKey: expB.boxSecretKey })).toThrow(/X25519 box keys/);
    expect(() => importIdentity({ ...expA, boxPublicKey: expB.boxPublicKey })).toThrow(/X25519 box keys/);
    expect(() => importIdentity({ ...expA, boxSecretKey: 'AAAA' })).toThrow(/invalid key lengths/);

    // Key rotation rejects self-rotation and invalid timestamps
    expect(() => createKeyRotationProof(alice, alice)).toThrow(/distinct/);
    const rot = createKeyRotationProof(alice, bob);
    expect(verifyKeyRotationProof({ ...rot, newDID: rot.previousDID })).toBe(false);
    expect(verifyKeyRotationProof({ ...rot, timestamp: 'bad-date' })).toBe(false);

    // canonicalJson omits undefined keys (matches JSON.stringify round-trip) & serializes Date
    const objWithUndef = { b: 2, opt: undefined, d: new Date('2026-01-01T00:00:00.000Z'), arr: [1, undefined] };
    const sig = signObject(objWithUndef, alice.edSecretKey);
    const roundTripped = JSON.parse(JSON.stringify(objWithUndef));
    expect(verifyObjectWithDID(roundTripped, sig, alice.did)).toBe(true);
    expect(canonicalJson({ a: undefined, b: 1 })).toBe('{"b":1}');
  });

  it('RevocationRegistry prevents unauthorized un-revocation; VC, VP & NumericPredicate enforce full bounds', async () => {
    const issuer = createIdentity();
    const holder = createIdentity();
    const mallory = createIdentity();

    const vc = issueVerifiableCredential({
      issuer,
      subjectDID: holder.did,
      claims: { clearance: 'high' },
    });

    const registry = new RevocationRegistry();
    expect(registry.revoke(createRevocationEntry(issuer, vc.id, 'compromised'))).toBe(true);
    expect(verifyVerifiableCredential(vc, Date.now(), registry).valid).toBe(false);

    // Mallory tries to overwrite Issuer's revocation entry via revoke() and importEntries()
    const malloryOverwrite = createRevocationEntry(mallory, vc.id, 'fake-unrevoke');
    registry.revoke(malloryOverwrite);
    registry.importEntries([malloryOverwrite]);

    // Credential MUST STILL BE REVOKED for Issuer!
    expect(registry.isRevoked(vc.id, issuer.did)).toBe(true);
    expect(registry.isRevoked(vc.id)).toBe(true);
    expect(registry.getEntry(vc.id, issuer.did)?.reason).toBe('compromised');
    expect(verifyVerifiableCredential(vc, Date.now(), registry)).toEqual({
      valid: false,
      reason: 'Credential revoked',
    });

    // Invalid expirationDate (NaN) and tampered proof metadata are rejected
    expect(verifyVerifiableCredential({ ...vc, expirationDate: 'not-a-date' }).reason).toBe('Credential expired');
    expect(
      verifyVerifiableCredential({ ...vc, proof: { ...vc.proof, created: '1999-01-01T00:00:00.000Z' } }).valid
    ).toBe(false);

    // Verifiable Presentation enforces expectedDomain, freshness, and non-empty credentials
    const freshVc = issueVerifiableCredential({ issuer, subjectDID: holder.did, claims: { ok: true } });
    const vp = createVerifiablePresentation(holder, [freshVc], 'chal-99', 'clinic.example');
    expect((await verifyVerifiablePresentation(vp, 'chal-99', Date.now(), undefined, 'clinic.example')).valid).toBe(true);
    expect((await verifyVerifiablePresentation(vp, 'chal-99', Date.now(), undefined, 'evil.example')).reason).toBe('Domain mismatch');
    expect(
      (await verifyVerifiablePresentation(vp, 'chal-99', Date.now() + 10_000, undefined, 'clinic.example', 1000)).reason
    ).toBe('Presentation expired');
    expect((await verifyVerifiablePresentation({ ...vp, createdAt: 'invalid' }, 'chal-99')).reason).toBe(
      'Invalid presentation timestamp'
    );
    const emptyVp = createVerifiablePresentation(holder, [], 'chal-empty');
    expect((await verifyVerifiablePresentation(emptyVp, 'chal-empty')).reason).toBe(
      'Presentation contains no credentials'
    );

    // NumericPredicate semantic expectations
    const pred = issueNumericPredicate(issuer, holder.did, 'score', 90, '>=', 80);
    expect(verifyNumericPredicate(pred, { issuer: issuer.did, subjectDID: holder.did, attribute: 'score', operator: '>=', threshold: 80 })).toBe(true);
    expect(verifyNumericPredicate(pred, { issuer: mallory.did })).toBe(false);
    expect(verifyNumericPredicate(pred, { subjectDID: mallory.did })).toBe(false);
    expect(verifyNumericPredicate(pred, { attribute: 'age' })).toBe(false);
    expect(verifyNumericPredicate(pred, { operator: '<=' })).toBe(false);
    expect(verifyNumericPredicate(pred, { threshold: 95 })).toBe(false);
  });

  it('EncryptedLocalStorage AAD key-binding, FileStorageBackend/AuditLog concurrency & IndexedDB tx.oncomplete', async () => {
    const mem = new MemoryStorageBackend();
    const store = new EncryptedLocalStorage(mem, 2_000);
    await expect(store.remove('k1')).rejects.toThrow(/locked/);

    await store.unlock('passphrase-1');
    await expect(store.set('__pdt_storage_salt__', 'x')).rejects.toThrow(/Reserved/);
    await expect(store.remove('__pdt_storage_salt__')).rejects.toThrow(/Reserved/);
    await expect(store.set('k-undef', undefined)).rejects.toThrow(/undefined/);

    await store.set('role:user', { admin: false });
    await store.set('role:admin', { admin: true });

    // Key-swap ciphertext relocation attack fails AES-GCM AAD verification
    const stolenCipher = mem.getItem('role:admin')!;
    mem.setItem('role:user', stolenCipher);
    await expect(store.get('role:user')).rejects.toThrow();

    // Legacy raw-base64 salt format continues to unlock cleanly
    const legacyMem = new MemoryStorageBackend();
    legacyMem.setItem('__pdt_storage_salt__', Buffer.alloc(16, 7).toString('base64'));
    const legacyStore = new EncryptedLocalStorage(legacyMem, 2_000);
    await legacyStore.unlock('legacy-pass');
    await legacyStore.set('ok', 42);
    expect(await legacyStore.get('ok')).toBe(42);

    // FileStorageBackend handles 10 concurrent writes without temp-file race
    const dir = await mkdtemp(join(tmpdir(), 'pdt-race-'));
    tempDirs.push(dir);
    const fileBackend = new FileStorageBackend(join(dir, 'concurrent.json'));
    await Promise.all(Array.from({ length: 10 }, (_, i) => fileBackend.setItem(`k${i}`, `v${i}`)));
    expect((await fileBackend.keys()).length).toBe(10);

    // IndexedDBStorageBackend clears rejected openDb promise & waits on tx.oncomplete
    let failFirstOpen = true;
    const idbData = new Map<string, string>();
    const realishFactory: MinimalIDBFactory = {
      open() {
        const req: Record<string, unknown> = { result: null, error: new Error('transient open fail') };
        queueMicrotask(() => {
          if (failFirstOpen) {
            failFirstOpen = false;
            (req.onerror as (() => void) | null)?.();
            return;
          }
          req.result = {
            objectStoreNames: { contains: () => true },
            createObjectStore: () => ({}),
            transaction: () => {
              const tx: Record<string, unknown> = { oncomplete: null, onabort: null, onerror: null, error: null };
              tx.objectStore = () => ({
                get: (k: string) => {
                  const r: Record<string, unknown> = { result: idbData.get(k), onsuccess: null, onerror: null };
                  queueMicrotask(() => (r.onsuccess as (() => void) | null)?.());
                  return r;
                },
                put: (v: string, k: string) => {
                  idbData.set(k, v);
                  const r: Record<string, unknown> = { onsuccess: null, onerror: null };
                  queueMicrotask(() => {
                    (r.onsuccess as (() => void) | null)?.();
                    (tx.oncomplete as (() => void) | null)?.();
                  });
                  return r;
                },
                delete: (k: string) => {
                  idbData.delete(k);
                  const r: Record<string, unknown> = { onsuccess: null, onerror: null };
                  queueMicrotask(() => {
                    (r.onsuccess as (() => void) | null)?.();
                    (tx.oncomplete as (() => void) | null)?.();
                  });
                  return r;
                },
                getAllKeys: () => {
                  const r: Record<string, unknown> = { result: Array.from(idbData.keys()), onsuccess: null, onerror: null };
                  queueMicrotask(() => (r.onsuccess as (() => void) | null)?.());
                  return r;
                },
              });
              return tx;
            },
          };
          (req.onsuccess as (() => void) | null)?.();
        });
        return req as unknown as IDBOpenDBRequest;
      },
    };
    const idb = new IndexedDBStorageBackend('retry-db', 'kv', realishFactory);
    await expect(idb.getItem('x')).rejects.toThrow(/transient open fail/);
    await idb.setItem('x', 'committed');
    expect(await idb.getItem('x')).toBe('committed');
    await idb.removeItem('x');
    expect(await idb.getItem('x')).toBeNull();

    // TamperEvidentAuditLog handles concurrent appends & deep-clones nested details
    const actor = createIdentity();
    const audit = new TamperEvidentAuditLog();
    const nested = { meta: { tag: 'original' } };
    await Promise.all([
      audit.append(actor, 'E0', nested),
      audit.append(actor, 'E1', { n: 1 }),
      audit.append(actor, 'E2', { n: 2 }),
      audit.append(actor, 'E3', { n: 3 }),
    ]);
    nested.meta.tag = 'mutated-externally';
    expect((audit.getEntries()[0].details as { meta: { tag: string } }).meta.tag).toBe('original');
    expect(audit.getEntries().map((e) => e.index)).toEqual([0, 1, 2, 3]);
    expect((await audit.verifyChain()).valid).toBe(true);
  });

  it('CRDT version-vector delta sync, canonical CRDTSet, CRDTCounter guards, Shamir VSS & GroupCharter guards', () => {
    // 3-replica delta sync via getVersionVector / diffSinceVector
    const dA = new CRDTSyncDoc('did:key:A');
    const dB = new CRDTSyncDoc('did:key:B');
    const dC = new CRDTSyncDoc('did:key:C');
    dA.set('a1', 1);
    dA.set('a2', 2);
    dA.set('a3', 3); // clock 3 on A
    dC.set('c1', 'from-c'); // clock 1 on C
    dB.merge(dC.getSnapshot()); // B has C's entry at clock 1
    // Scalar diffSince(3) from B would omit c1, whereas diffSinceVector catches it cleanly!
    const vecDelta = dB.diffSinceVector(dA.getVersionVector());
    dA.merge(vecDelta);
    expect(dA.get('c1')).toBe('from-c');
    expect(() => dA.set('__proto__', 'bad')).toThrow(/Forbidden/);
    expect(dA.merge({ version: '1.0', actorDID: 'x', clock: 1, entries: { constructor: { value: 1, clock: 99, actorDID: 'x', updatedAt: 1 } } })).toEqual([]);

    // CRDTSet matches objects regardless of key insertion order
    const set = new CRDTSet<Record<string, number>>('did:key:A');
    set.add({ b: 2, a: 1 });
    expect(set.has({ a: 1, b: 2 })).toBe(true);
    expect(set.remove({ a: 1, b: 2 })).toBe(1);
    expect(set.has({ b: 2, a: 1 })).toBe(false);

    // CRDTCounter ignores NaN / negative remote values
    const cnt = new CRDTCounter('did:key:A');
    cnt.increment(5);
    cnt.merge({ p: { evil: Number.NaN, neg: -10 }, n: { evil: Number.POSITIVE_INFINITY, neg: -3 } });
    expect(cnt.value()).toBe(5);

    // CRDTList deterministic tie-break
    const list = new CRDTList<string>('did:key:zB');
    list.merge([
      { id: '1:did:key:zB:1', clock: 1, actorDID: 'did:key:zB', value: 'B' },
      { id: '1:did:key:zA:1', clock: 1, actorDID: 'did:key:zA', value: 'A' },
    ]);
    expect(list.toArray()).toEqual(['A', 'B']);

    // Shamir non-integer index & empty share rejected + guardian share commitment catches dishonest guardian
    expect(() => combineSharesShamir([{ index: 1.5, dataBase64: 'AQ==' }, { index: 2, dataBase64: 'Ag==' }])).toThrow(/Invalid or duplicate/);
    expect(() => combineSharesShamir([{ index: 1, dataBase64: '' }, { index: 2, dataBase64: '' }])).toThrow(/empty/);

    const owner = createIdentity();
    const guardians = [createIdentity(), createIdentity(), createIdentity()];
    const bundle = createSocialRecoveryBundle(owner, guardians.map((g) => g.did), 2);
    const s0 = unwrapGuardianShare(bundle, guardians[0])!;
    const s1 = unwrapGuardianShare(bundle, guardians[1])!;
    const s2 = unwrapGuardianShare(bundle, guardians[2])!;
    const tamperedS0 = { ...s0, dataBase64: Buffer.alloc(32, 0xff).toString('base64') };

    expect(verifyGuardianShare(bundle, s0)).toBe(true);
    expect(verifyGuardianShare(bundle, tamperedS0)).toBe(false);
    // Passing 3 shares where 1 is dishonest still recovers using the 2 verified shares!
    const recovered = recoverIdentityFromShares(bundle, [tamperedS0, s1, s2]);
    expect(recovered.did).toBe(owner.did);

    // GroupCharter structural validation
    const { charter } = createGroupCharter(owner, 'grp-v', [guardians[0].did]);
    expect(verifyGroupCharter({ ...charter, epoch: 1.5 })).toBe(false);
    expect(verifyGroupCharter({ ...charter, memberDIDs: [guardians[0].did] })).toBe(false);
  });

  it('Onion sender spoofing blocked, forged intermediate ACKs blocked, PubSub TTL & SemVer caps fixed', async () => {
    const alice = createIdentity();
    const bob = createIdentity();
    const mallory = createIdentity();

    // Mallory tries to forge an unsigned / spoofed-senderDID onion packet claiming to be Alice
    const forgedLayer = sealBox(
      new TextEncoder().encode(
        JSON.stringify({
          type: 'final',
          senderDID: alice.did,
          recipientDID: bob.did,
          senderSignature: 'forged-sig',
          inner: Buffer.from('spoofed').toString('base64'),
        })
      ),
      bob.boxPublicKey
    );
    expect(
      unwrapOnionLayer(new TextEncoder().encode(JSON.stringify(forgedLayer)), {
        publicKey: bob.boxPublicKey,
        secretKey: bob.boxSecretKey,
      }, bob.did)
    ).toBeNull();

    // Valid onion built for Bob cannot be delivered to Mallory (recipientDID binding)
    const validForBob = buildOnionPacket(new TextEncoder().encode('real'), [bob.did], alice);
    expect(
      unwrapOnionLayer(validForBob, { publicKey: bob.boxPublicKey, secretKey: bob.boxSecretKey }, mallory.did)
    ).toBeNull();

    // HopRouter rejects mismatched payloadSize
    const routerA = new HopRouter(alice, { forwardEnvelope: async () => {}, onLocalDelivery: () => {} });
    const routerB = new HopRouter(bob, { forwardEnvelope: async () => {}, onLocalDelivery: () => {} });
    const badSizeEnv = routerA.signEnvelope({
      messageId: 'm-size-lie',
      senderId: 'onion-sealed',
      recipientId: 'onion-sealed',
      hopPath: [],
      ttl: 3,
      timestamp: new Date().toISOString(),
      payload: validForBob,
      payloadSize: 1, // lies about payload length
    });
    expect(routerB.validateEnvelope(badSizeEnv)).toBe(false);

    // Forged ACK from Mallory for a message Alice sent to Bob is rejected & does NOT delete MessageStore entry
    const net = new VirtualMeshNetwork();
    const nodeA = net.createNode(alice);
    const queued = await nodeA.send(new TextEncoder().encode('keep-queued'), bob.did);
    expect(queued.status).toBe('queued');
    const fakeAckCore = {
      messageId: queued.messageId,
      recipientDID: mallory.did,
      timestamp: new Date().toISOString(),
    };
    expect(
      nodeA.receiveAck({
        ...fakeAckCore,
        reversePath: [alice.did],
        signature: signObject(fakeAckCore, mallory.edSecretKey),
      })
    ).toBe(false);
    expect(nodeA.messageStore.getPendingCount()).toBe(1);

    // Epidemic admission control & failed handoff retention
    const strictNode = new MeshNode(
      bob,
      {
        getNeighbors: () => [{ did: mallory.did, latencyMs: 5 }],
        sendDiscoveryRequest: async () => {},
        sendDiscoveryResponse: async () => {},
        sendEnvelope: async () => {},
        sendEpidemic: async () => {
          throw new Error('link failed');
        },
      },
      { requirePoW: true, powDifficulty: 2 }
    );
    const epCore = {
      messageId: 'ep-unadmitted',
      senderDID: mallory.did,
      recipientDID: bob.did,
      encryptedPayload: encryptBytes(new Uint8Array([1]), bob.boxPublicKey, mallory.boxSecretKey),
    };
    expect(
      await strictNode.receiveEpidemic({
        ...epCore,
        ttl: 3,
        hops: [mallory.did],
        signature: signObject(epCore, mallory.edSecretKey),
      })
    ).toBe('dropped');
    // Excessive epidemic TTL (> 10) dropped
    expect(
      await nodeA.receiveEpidemic({
        ...epCore,
        ttl: 99,
        hops: [mallory.did],
        signature: signObject(epCore, mallory.edSecretKey),
      })
    ).toBe('dropped');
    // Failed epidemic handoff retains message in store
    await strictNode.send(new TextEncoder().encode('retain-me'), alice.did, { epidemicFallback: true });
    expect(await strictNode.retryQueuedMessages()).toEqual([]);
    expect(strictNode.messageStore.getPendingCount()).toBe(1);

    // ChunkReassembler bounds & malformed base64
    const reassembler = new ChunkReassembler(60_000, 1);
    const chunks = await splitPayloadIntoChunks(new Uint8Array(100), 50);
    expect((await reassembler.addChunk(alice.did, { ...chunks[0], dataBase64: '%%%bad%%%' })).error).toMatch(/Malformed/);
    await reassembler.addChunk(alice.did, chunks[0]);
    await reassembler.addChunk(bob.did, chunks[0]);
    expect(reassembler.getPendingCount()).toBe(1);

    // TopicMesh TTL cap & malformed base64 + Capabilities SemVer comparison & PROTOCOL_IDS
    expect(PROTOCOL_IDS.PUBSUB).toBe('/playdate/pubsub/1.0.0');
    expect(PROTOCOL_IDS.CAPS).toBe('/playdate/caps/1.0.0');
    const pub = new TopicMesh(alice);
    const m = await pub.publish('t', new Uint8Array([1, 2]));
    const sub = new TopicMesh(bob);
    expect(await sub.receive({ ...m, ttl: MAX_PUBSUB_TTL + 5 })).toBe('dropped');

    const adOld = createCapabilityAd(alice, { protocolVersion: '1.2.1' });
    const adNew = createCapabilityAd(bob, { protocolVersion: '1.10.0' });
    expect(negotiateCapabilities(adOld, adNew)?.agreedVersion).toBe('1.2.1');
    expect(negotiateCapabilities(adNew, adOld)?.agreedVersion).toBe('1.2.1');
    expect(negotiateCapabilities({ ...adOld, maxFrameBytes: 0 }, adNew)).toBeNull();
  });

  it('Naming revocation persistence, Topology replay/eviction/max-flow, SSRF/redirect/streaming & RelayServer hardening', async () => {
    const alice = createIdentity();
    const bob = createIdentity();
    const mallory = createIdentity();

    // 1. Long-TTL (365-day) name revoked early MUST NOT resurrect after 2 days
    const dht = new GossipNamingDHT();
    const reg = new NameRegistry(dht);
    const resolver = new NameResolver(dht);
    const t0 = 1_700_000_000_000;
    expect((await reg.register(alice, '.playdate', '/bad')).registered).toBe(false);
    expect((await reg.register(alice, 'longlived.playdate', '/a', 365 * 86_400, t0)).registered).toBe(true);
    expect((await reg.transferName(alice, 'longlived.playdate', 'bad-did', '/x', 3600, t0 + 1000)).transferred).toBe(false);
    expect((await reg.transferName(alice, 'longlived.playdate', bob.did, '/x', -5, t0 + 1000)).transferred).toBe(false);
    expect((await reg.revokeName(alice, 'longlived.playdate', t0 + 2000)).revoked).toBe(true);
    // 10 days later: still revoked!
    expect(await resolver.resolve('longlived.playdate', t0 + 10 * 86_400_000, true)).toBeNull();

    // Transfer signature stays verifiable on resolved winner
    await reg.register(alice, 'transferable.playdate', '/a', 86_400, t0);
    await reg.transferName(alice, 'transferable.playdate', bob.did, '/b', 86_400, t0 + 1000);
    const resolvedTransfer = await resolver.resolve('transferable.playdate', t0 + 2000, true);
    expect(resolvedTransfer?.did).toBe(bob.did);
    expect(verifyNameRecordSignature(resolvedTransfer!)).toBe(true);

    // Newly joined GossipNamingDHT receiving fresh + backdated hijack in same batch picks fresh honest record
    const freshDht = new GossipNamingDHT();
    const tmpA = new MemoryNamingDHT();
    const tmpM = new MemoryNamingDHT();
    const honestRec = (await new NameRegistry(tmpA).register(alice, 'fresh.playdate', '/a', 86_400, t0)).record!;
    const hijackRec = (await new NameRegistry(tmpM).register(mallory, 'fresh.playdate', '/m', 86_400, t0 - 600_000)).record!;
    await freshDht.mergeGossipBatch([hijackRec, honestRec], t0);
    expect((await new NameResolver(freshDht).resolve('fresh.playdate', t0))?.did).toBe(alice.did);

    // 2. TopologyManager monotonicity, inbound edge scrubbing on eviction, & AdaptiveRouter max-flow eclipse check
    const topo = new TopologyManager();
    const annA2 = new NeighborAnnouncer(alice, '/a').createAnnouncement(
      [{ did: bob.did, signalStrength: 90, latency: 5, transport: 'wifi-direct' }],
      10,
      t0 + 10_000
    );
    const annA1Old = new NeighborAnnouncer(alice, '/a').createAnnouncement([], 0, t0);
    expect(topo.processAnnouncement(annA2, t0 + 10_000)).toBe(true);
    expect(topo.processAnnouncement(annA1Old, t0 + 10_000)).toBe(false); // stale replay rejected

    // Evicting bob scrubs alice -> bob inbound edge so bob cannot linger as ghost hop
    topo.recordDirectObservation(bob.did, mallory.did, { signalStrength: 80, latency: 5, transport: 'wifi-direct' }, t0);
    topo.pruneStaleNodes(t0 + 61 * 60_000);
    expect(topo.getEdges(alice.did)).toEqual([]);

    // AdaptiveRouter max-flow eclipse resistance excludes poisoned nodes & blocks stale backpressure
    const topo2 = new TopologyManager();
    const trust = new TrustScoreManager();
    const router = new AdaptiveRouter(topo2, trust);
    const mids = [createIdentity(), createIdentity(), createIdentity()];
    topo2.processAnnouncement(
      new NeighborAnnouncer(alice, '/a').createAnnouncement(
        mids.map((m) => ({ did: m.did, signalStrength: 90, latency: 10, transport: 'wifi-direct' as const })),
        0,
        t0
      ),
      t0
    );
    for (const m of mids) {
      topo2.processAnnouncement(
        new NeighborAnnouncer(m, '/m').createAnnouncement(
          [{ did: bob.did, signalStrength: 90, latency: 10, transport: 'wifi-direct' }],
          0,
          t0
        ),
        t0
      );
    }
    expect(router.hasEclipseResistance(alice.did, bob.did, 3)).toBe(true);
    trust.flagRoutePoisoning(mids[0].did);
    // Route-poisoned node cannot climb back out via recordRelaySuccess
    for (let i = 0; i < 10; i++) trust.recordRelaySuccess(mids[0].did);
    expect(trust.getScore(mids[0].did)).toBe(0);
    expect(router.hasEclipseResistance(alice.did, bob.did, 3)).toBe(false);
    expect(router.hasEclipseResistance(alice.did, bob.did, 2)).toBe(true);

    const lm = new LoadManager(mids[1]);
    const oldBp = lm.createBackpressureSignal(t0 - 120_000);
    expect(router.handleBackpressure(oldBp, 30_000, t0)).toBe(false);

    // PoW invalid difficulty & maxAttempts
    await expect(mineDIDRegistration(alice, 0)).rejects.toThrow(/between 1 and 16/);
    await expect(mineDIDRegistration(alice, 6, { maxAttempts: 1 })).rejects.toThrow(/maxAttempts/);
    expect(await verifyDIDRegistration({ did: alice.did, nonce: '0', hash: '0', timestamp: '', signature: '' }, 99)).toBe(false);

    // 3. FetchInternetForwarder SSRF, redirect & streaming byte-limit checks + Gateway/Bridge expiry
    expect(isPrivateOrLoopbackHost('127.0.0.1')).toBe(true);
    expect(isPrivateOrLoopbackHost('169.254.169.254')).toBe(true);
    expect(isPrivateOrLoopbackHost('192.168.1.5')).toBe(true);
    expect(isPrivateOrLoopbackHost('172.16.0.1')).toBe(true);
    expect(isPrivateOrLoopbackHost('[::1]')).toBe(true);
    expect(isPrivateOrLoopbackHost('api.example.org')).toBe(false);

    const ssrfFwd = new FetchInternetForwarder({
      maxResponseBytes: 16,
      fetchImpl: async (url) => {
        if (String(url).includes('redirect')) return new Response(null, { status: 302, headers: { location: 'http://127.0.0.1/' } });
        if (String(url).includes('cl-big')) return new Response('tiny', { status: 200, headers: { 'content-length': '9999' } });
        const stream = new ReadableStream({
          start(ctrl) {
            ctrl.enqueue(new Uint8Array(10).fill(1));
            ctrl.enqueue(new Uint8Array(10).fill(2));
            ctrl.close();
          },
        });
        return new Response(stream, { status: 200 });
      },
    });
    await expect(ssrfFwd.forward('http://127.0.0.1:8080/admin', new Uint8Array())).rejects.toThrow(/private or loopback/i);
    await expect(ssrfFwd.forward('http://169.254.169.254/latest/meta-data/', new Uint8Array())).rejects.toThrow(/private or loopback/i);
    await expect(ssrfFwd.forward('https://api.example.org/redirect', new Uint8Array())).rejects.toThrow(/redirects are disallowed/i);
    await expect(ssrfFwd.forward('https://api.example.org/cl-big', new Uint8Array())).rejects.toThrow(/exceeds limit/i);
    await expect(ssrfFwd.forward('https://api.example.org/stream-big', new Uint8Array())).rejects.toThrow(/exceeds limit/i);

    const gwDht = new MemoryGatewayDHT();
    await gwDht.announceGateway(createGatewayAnnouncement(alice, { internetBridge: true, dnsResolver: false, contentCache: true }, 200, t0 - 10_000_000));
    expect(await new GatewayManager(gwDht).discoverGateways(undefined, t0)).toEqual([]);

    const bridge = new InternetBridge(alice, { forward: async () => new Uint8Array() }, { maxCacheEntries: 1, cacheTtlMs: 100 });
    bridge.cacheContent('https://a.test/1', new Uint8Array([1]));
    bridge.cacheContent('https://a.test/2', new Uint8Array([2]));
    expect(bridge.getCachedContent('https://a.test/1')).toBeNull();
    expect(bridge.getCachedContent('https://a.test/2', Date.now() + 500)).toBeNull();

    // 4. RelayServer reservation enforcement, negative byte rejection & signed RelayAnnouncement discovery
    const relayStore: RelayAnnouncement[] = [];
    const relayDht: RelayDHTAdapter = {
      async provide(_ns, r) {
        relayStore.push(r);
      },
      async findProviders() {
        return relayStore;
      },
    };
    const contrib = await initRelayContribution(alice, {
      multiaddr: '/ip4/198.51.100.10/tcp/4001',
      dht: relayDht,
      capabilityEnv: { getBattery: async () => ({ charging: true }), checkPublicReachability: async () => true },
      serverOptions: { requireSignedReservations: true, powDifficulty: 1 },
    });
    expect(contrib.mode).toBe('server');
    const srv = contrib.server!;
    expect(verifyRelayAnnouncement(relayStore[0])).toBe(true);
    // Unreserved peer CANNOT open a relayed connection when requireSignedReservations is enabled
    expect(srv.acceptConnection(bob.did, mallory.did).accepted).toBe(false);

    const powBob = await mineDIDRegistration(bob, 1);
    const resReq = await createRelayReservation(bob, alice.did, powBob);
    expect((await srv.reserveWithProof(resReq)).accepted).toBe(true);
    const conn = srv.acceptConnection(bob.did, mallory.did);
    expect(conn.accepted).toBe(true);
    // Negative byte transfer cannot reduce quota
    expect(srv.recordDataTransfer(conn.sessionId!, -100).allowed).toBe(false);

    // RelayDiscovery rejects forged signed announcements and probes latency locally (ignores spoofed latencyMs: -1)
    const rogueAnn = signRelayAnnouncement(mallory, {
      operatorDID: mallory.did,
      multiaddr: '/ip4/198.51.100.99/tcp/4001',
      namespace: PLAYDATE_RELAY_NAMESPACE,
      limits: srv.getLimits(),
      announcedAt: new Date().toISOString(),
      latencyMs: -1,
    });
    relayStore.push({ ...rogueAnn, signature: 'tampered' });
    relayStore.push({ ...rogueAnn, signature: undefined }); // unsigned
    const strictDisc = new RelayDiscovery(relayDht, {
      requireSignedAnnouncements: true,
      measureLatency: async (addr) => (addr.includes('.10/') ? 15 : 500),
    });
    const found = await strictDisc.discoverRelays();
    expect(found).toHaveLength(1);
    expect(found[0].operatorDID).toBe(alice.did);
    expect(found[0].latencyMs).toBe(15);

    // BroadcastChannelTransport configurable transportName & bye cleanup
    const bus = new MemoryBroadcastBus();
    const bc1 = new BroadcastChannelTransport('bc-1', { bus, useNativeBroadcastChannel: false, transportName: 'bluetooth' });
    const bc2 = new BroadcastChannelTransport('bc-2', { bus, useNativeBroadcastChannel: false, transportName: 'bluetooth' });
    expect(bc1.name).toBe('bluetooth');
    expect(await bc1.discover()).toContain('bc-2');
    bc2.close();
    expect(await bc1.discover()).not.toContain('bc-2');
    bc1.close();
  });

  it('PlayDateNode encrypted & signed snapshots, TcpMeshPeer limits/timeouts, and CLI @file / stdin inputs', async () => {
    const net1 = new VirtualMeshNetwork();
    const alice = new PlayDateNode({ meshNetwork: net1, requirePoW: true, powDifficulty: 1 });
    const bob = new PlayDateNode({ meshNetwork: net1, powDifficulty: 1 });
    await alice.mineAdmissionPoW(); // uses configured powDifficulty = 1
    const bobReg = await bob.mineAdmissionPoW();
    expect(await alice.admitPeerPoW(bobReg)).toBe(true);

    // Signed snapshot catches trustScore tampering
    const snap = alice.exportSnapshot();
    const tamperedSnap = { ...snap, trustScores: [{ did: bob.identity.did, score: 100, messagesRelayed: 99, messagesDropped: 0, uptime: 100, lastUpdated: '' }] };
    await expect(PlayDateNode.fromSnapshot(tamperedSnap)).rejects.toThrow(/Invalid snapshot signature/);

    // Encrypted snapshot hides private keys at rest & restores registration + admittedPeers
    const encSnap = await alice.exportEncryptedSnapshot('vault-passphrase', 2_000);
    expect(encSnap).not.toContain(exportIdentity(alice.identity).edSecretKey);
    const restored = await PlayDateNode.fromEncryptedSnapshot(encSnap, 'vault-passphrase', {
      meshNetwork: net1,
      requirePoW: true,
      powDifficulty: 1,
    });
    expect(restored.identity.did).toBe(alice.identity.did);
    expect(restored.getRegistration()?.hash).toBe(alice.getRegistration()?.hash);
    expect(restored.mesh.isPeerAllowed(bob.identity.did)).toBe(true);
    await expect(PlayDateNode.fromEncryptedSnapshot('{"v":2}', 'vault-passphrase')).rejects.toThrow(/Invalid encrypted snapshot/);

    // TcpMeshPeer handshake timeout, maxConnections & duplicate-peer replacement
    const server = new TcpMeshPeer(createIdentity(), { handshakeTimeoutMs: 120, maxConnections: 2 });
    const client = new TcpMeshPeer(createIdentity(), { handshakeTimeoutMs: 500 });
    tcpPeers.push(server, client);
    const addr = await server.listen(0, '127.0.0.1');

    // Idle unauthenticated socket times out cleanly
    await new Promise<void>((resolve) => {
      const idle = net.createConnection({ host: addr.host, port: addr.port });
      idle.resume();
      idle.on('close', () => resolve());
      idle.on('error', () => resolve());
    });

    // Connect twice from same peer -> old socket closed, new socket stays registered
    expect(await client.connect(addr.host, addr.port, 5, server.identity.did)).toBe(server.identity.did);
    expect(await client.connect(addr.host, addr.port, 5, server.identity.did)).toBe(server.identity.did);
    await new Promise((r) => setTimeout(r, 30));
    expect(server.node.getNetworkStats().directNeighbors).toBe(1);

    // CLI supports @file and - (stdin) for secrets + pow mine preserves identity
    const dir = await mkdtemp(join(tmpdir(), 'pdt-cli-'));
    tempDirs.push(dir);
    const out: string[] = [];
    const err: string[] = [];
    const issuerId = createIdentity();
    const idPath = join(dir, 'id.json');
    await writeFile(idPath, JSON.stringify(exportIdentity(issuerId)), 'utf8');

    // pow mine without identity outputs usable identity + registration
    expect(await runCli(['pow', 'mine', '1'], { stdout: (s) => out.push(s), stderr: (s) => err.push(s) })).toBe(0);
    const minedNew = JSON.parse(out.at(-1)!);
    expect(minedNew.identity.did).toBe(minedNew.did);

    // pow mine with @file mines for the existing identity
    expect(await runCli(['pow', 'mine', '1', `@${idPath}`], { stdout: (s) => out.push(s), stderr: (s) => err.push(s) })).toBe(0);
    expect(JSON.parse(out.at(-1)!).did).toBe(issuerId.did);

    // vc issue reading issuer from stdin (-) and claims from inline
    const subject = createIdentity();
    expect(
      await runCli(['vc', 'issue', '-', subject.did, '{"tier":"gold"}'], {
        stdout: (s) => out.push(s),
        stderr: (s) => err.push(s),
        readStdin: async () => JSON.stringify(exportIdentity(issuerId)),
      })
    ).toBe(0);
    expect(JSON.parse(out.at(-1)!).issuer).toBe(issuerId.did);
  });

  it('Edge guard parity: ratchet v1/skip-cap, social recovery commitments, mesh/TCP/gateway/relay/CLI bounds', async () => {
    const a = createIdentity();
    const b = createIdentity();
    const c = createIdentity();

    // 1. Ratchet: v1 packet branch, malformed base64 dhPublicKey, non-integer prevChainLen, skippedKeys cap
    const rA = await ForwardSecretSession.create(a, b.did, { maxSkip: 5 });
    const rB = await ForwardSecretSession.create(b, a.did, { maxSkip: 5 });
    const pkt0 = await rA.encrypt(new TextEncoder().encode('v2-0'));
    expect(await rB.decrypt({ ...pkt0, dhPublicKey: '%%%bad-base64%%%' })).toBeNull();
    expect(await rB.decrypt({ ...pkt0, v: 1 })).toBeNull(); // v1 key mismatch fails AEAD cleanly
    const manySkipped: Array<[string, string]> = Array.from({ length: 205 }, (_, i) => [
      `0:${i}`,
      Buffer.alloc(32, i & 0xff).toString('base64'),
    ]);
    const cappedSession = ForwardSecretSession.importState({ ...rB.exportState(), skippedKeys: manySkipped }, 5);
    expect(cappedSession.exportState().skippedKeys.length).toBeLessThanOrEqual(200);

    // 2. SocialRecovery verifyGuardianShare & unwrapGuardianShare edge paths
    const bundle = createSocialRecoveryBundle(a, [b.did, c.did], 2);
    expect(verifyGuardianShare({ ...bundle, signature: 'bad' }, { index: 1, dataBase64: 'AA==' })).toBe(false);
    expect(verifyGuardianShare(bundle, { index: 99, dataBase64: 'AA==' })).toBe(false);
    expect(verifyGuardianShare(bundle, { index: 1, dataBase64: '%%%bad%%%' })).toBe(false);
    const legacyShares = bundle.shares.map(({ shareHash: _h, ...rest }) => rest);
    const legacyUnsigned = {
      version: bundle.version,
      ownerDID: bundle.ownerDID,
      threshold: bundle.threshold,
      totalShares: bundle.totalShares,
      shares: legacyShares,
      createdAt: bundle.createdAt,
    };
    const legacyBundle = { ...legacyUnsigned, signature: signObject(legacyUnsigned, a.edSecretKey) };
    expect(verifyGuardianShare(legacyBundle, { index: 1, dataBase64: 'AA==' })).toBe(true);
    const badInnerShares = [{
      guardianDID: b.did,
      index: 1,
      sealedShare: sealBox(new TextEncoder().encode('not-json'), b.boxPublicKey),
    }];
    const badInnerUnsigned = { ...legacyUnsigned, shares: badInnerShares };
    expect(unwrapGuardianShare({ ...badInnerUnsigned, signature: signObject(badInnerUnsigned, a.edSecretKey) }, b)).toBeNull();
    const mismatchIdxShares = [{
      guardianDID: b.did,
      index: 1,
      sealedShare: sealBox(new TextEncoder().encode(JSON.stringify({ index: 2, dataBase64: 'AA==' })), b.boxPublicKey),
    }];
    const mismatchIdxUnsigned = { ...legacyUnsigned, shares: mismatchIdxShares };
    expect(unwrapGuardianShare({ ...mismatchIdxUnsigned, signature: signObject(mismatchIdxUnsigned, a.edSecretKey) }, b)).toBeNull();

    // 3. RevocationRegistry no-issuer lookup false branch
    const regRev = new RevocationRegistry();
    expect(regRev.isRevoked('non-existent')).toBe(false);
    expect(regRev.getEntry('non-existent')).toBeUndefined();

    // 4. Capabilities equal SemVer & short version + bad timestamp
    const adEq1 = createCapabilityAd(a, { protocolVersion: '1.2' });
    const adEq2 = createCapabilityAd(b, { protocolVersion: '1.2.0' });
    expect(negotiateCapabilities(adEq1, adEq2)?.agreedVersion).toBe('1.2');
    expect(negotiateCapabilities({ ...adEq1, timestamp: 'bad' }, adEq2)).toBeNull();

    // 5. MessageStore importState cap & oversize skip + chunking max chunks guard
    const ms = new MessageStore({ maxMessages: 1, maxMessageSize: 4 });
    const loaded = ms.importState([
      {
        messageId: 'too-big',
        recipientDID: b.did,
        payloadBase64: Buffer.alloc(10).toString('base64'),
        firstAttempt: '',
        lastAttempt: '',
        nextRetryAt: 0,
        attempts: 1,
        expiresAt: new Date(Date.now() + 60_000).toISOString(),
      },
      {
        messageId: 'ok-1',
        recipientDID: b.did,
        payloadBase64: Buffer.alloc(2).toString('base64'),
        firstAttempt: '',
        lastAttempt: '',
        nextRetryAt: 0,
        attempts: 1,
        expiresAt: new Date(Date.now() + 60_000).toISOString(),
      },
      {
        messageId: 'ok-2-capped',
        recipientDID: b.did,
        payloadBase64: Buffer.alloc(2).toString('base64'),
        firstAttempt: '',
        lastAttempt: '',
        nextRetryAt: 0,
        attempts: 1,
        expiresAt: new Date(Date.now() + 60_000).toISOString(),
      },
    ]);
    expect(loaded).toBe(1);
    await expect(splitPayloadIntoChunks(new Uint8Array(2000), 1)).rejects.toThrow(/maximum chunk count/);

    // 6. TopicMesh malformed base64 signed payload dropped
    const subB = new TopicMesh(b);
    const badB64Core = {
      messageId: 'ps-bad-b64',
      topic: 'alerts',
      publisherDID: a.did,
      payloadBase64: '%%%invalid%%%',
      timestamp: new Date().toISOString(),
    };
    expect(
      await subB.receive({
        ...badB64Core,
        ttl: 3,
        signature: signObject(badB64Core, a.edSecretKey),
      })
    ).toBe('dropped');

    // 7. TopologyManager invalid timestamp & maxPaths bound + AdaptiveRouter out-of-order backpressure & self eclipse
    const topo = new TopologyManager();
    const badTsAnn = new NeighborAnnouncer(a, '/a').createAnnouncement([], 0, 1_700_000_000_000);
    expect(topo.processAnnouncement({ ...badTsAnn, timestamp: 'bad' }, 1_700_000_000_000)).toBe(false);
    const tNow = 1_700_000_000_000;
    topo.processAnnouncement(
      new NeighborAnnouncer(a, '/a').createAnnouncement(
        [
          { did: b.did, signalStrength: 90, latency: 5, transport: 'wifi-direct' },
          { did: c.did, signalStrength: 90, latency: 5, transport: 'wifi-direct' },
        ],
        0,
        tNow
      ),
      tNow
    );
    const d = createIdentity();
    topo.recordDirectObservation(b.did, d.did, { signalStrength: 90, latency: 5, transport: 'wifi-direct' }, tNow);
    topo.recordDirectObservation(c.did, d.did, { signalStrength: 90, latency: 5, transport: 'wifi-direct' }, tNow);
    expect(topo.findAllPaths(a.did, d.did, 7, 1)).toHaveLength(1);

    const ar = new AdaptiveRouter(topo);
    expect(ar.hasEclipseResistance(a.did, a.did, 3)).toBe(true);
    const lmB = new LoadManager(b);
    expect(ar.handleBackpressure(lmB.createBackpressureSignal(tNow + 5000), 30_000, tNow + 5000)).toBe(true);
    expect(ar.handleBackpressure(lmB.createBackpressureSignal(tNow + 1000), 30_000, tNow + 5000)).toBe(false); // older monotonic reject

    // 8. FetchInternetForwarder non-streaming Response fallback exceeding limit
    const nonStreamFwd = new FetchInternetForwarder({
      maxResponseBytes: 4,
      fetchImpl: async () =>
        ({
          ok: true,
          status: 200,
          headers: new Headers(),
          body: null,
          arrayBuffer: async () => new Uint8Array(10).buffer,
        }) as unknown as Response,
    });
    await expect(nonStreamFwd.forward('https://api.example.org/nostream', new Uint8Array())).rejects.toThrow(/exceeds limit/);

    // 9. BroadcastChannelTransport malformed base64 ignored without throw
    const bus = new MemoryBroadcastBus();
    const bcRx = new BroadcastChannelTransport('rx', { bus, useNativeBroadcastChannel: false });
    await bcRx.receive(() => {});
    bus.post('playdate-mesh-local', { kind: 'data', from: 'tx', to: 'rx', dataBase64: '%%%bad%%%' });
    bcRx.close();

    // 10. PathDiscovery stale request, bad TTL, negative latency response & duplicate reverse response
    const pdA = new PathDiscovery(a, {
      getDirectNeighbors: () => [{ did: b.did, latencyMs: 5 }],
      sendDiscoveryRequest: async () => {},
      sendDiscoveryResponse: async () => {},
    });
    const staleReq = pdA.createSignedRequest(c.did, tNow - 120_000);
    await pdA.receiveDiscoveryRequest(staleReq, tNow);
    const badTtlReq = { ...pdA.createSignedRequest(c.did, tNow), ttl: 99 };
    await pdA.receiveDiscoveryRequest(badTtlReq, tNow);
    pdA.receiveDiscoveryResponse({
      requestId: 'r-neg',
      path: [a.did, c.did],
      latency: -5,
      responderDID: b.did,
      signature: 'x',
    });

    // 11. TcpMeshPeer maxConnections & self-connect rejection
    const cappedPeer = new TcpMeshPeer(a, { maxConnections: 1, handshakeTimeoutMs: 300 });
    const selfClone = new TcpMeshPeer(a, { handshakeTimeoutMs: 300 });
    tcpPeers.push(cappedPeer, selfClone);
    const cappedAddr = await cappedPeer.listen(0, '127.0.0.1');
    // Self-connection (same DID) rejected cleanly
    await expect(selfClone.connect(cappedAddr.host, cappedAddr.port)).rejects.toThrow();
    const otherClient = new TcpMeshPeer(b, { handshakeTimeoutMs: 500 });
    const thirdClient = new TcpMeshPeer(c, { handshakeTimeoutMs: 500 });
    tcpPeers.push(otherClient, thirdClient);
    await otherClient.connect(cappedAddr.host, cappedAddr.port);
    await expect(thirdClient.connect(cappedAddr.host, cappedAddr.port)).rejects.toThrow();

    // 12. capabilityDetection ignores private/null ICE candidates + CLI invalid audit & @file recovery
    const prevRtc = (globalThis as Record<string, unknown>).RTCPeerConnection;
    (globalThis as Record<string, unknown>).RTCPeerConnection = class {
      onicecandidate: ((e: unknown) => void) | null = null;
      createDataChannel() {}
      async createOffer() { return {}; }
      async setLocalDescription() {
        this.onicecandidate?.({ candidate: null });
        this.onicecandidate?.({ candidate: { candidate: 'candidate:1 1 udp 1 192.168.1.5 1234 typ host' } });
      }
      close() {}
    };
    try {
      expect(await defaultCheckPublicReachability({ timeoutMs: 30 })).toBe(false);
    } finally {
      (globalThis as Record<string, unknown>).RTCPeerConnection = prevRtc;
    }

    const cliOut: string[] = [];
    const cliErr: string[] = [];
    const badAudit = [{ index: 0, timestamp: '', actorDID: a.did, eventType: 'X', details: {}, previousHash: 'bad', entryHash: 'bad', signature: 'bad' }];
    expect(
      await runCli(['audit', 'verify', JSON.stringify(badAudit)], {
        stdout: (s) => cliOut.push(s),
        stderr: (s) => cliErr.push(s),
      })
    ).toBe(1);

    // PlayDateNode importAdmittedPeers ignores invalid DIDs & encrypted snapshot missing payload check
    const pdNode = new PlayDateNode({ identity: a });
    pdNode.mesh.importAdmittedPeers([b.did, 'not-a-did']);
    expect(pdNode.mesh.exportAdmittedPeers()).toContain(b.did);
    expect(pdNode.mesh.exportAdmittedPeers()).not.toContain('not-a-did');

    // 13. Additional branch coverage: MeshNode offline ACK, epidemic TTL=1 & LoadManager drop, PathDiscovery legacy sig & dedupe, Onion corrupt binary hop, Topology old ann & maxHops
    const saturatedLoad = new LoadManager(b, { maxQueueDepth: 1 });
    saturatedLoad.setQueueDepth(1);
    const loadedNode = new MeshNode(
      b,
      {
        getNeighbors: () => [],
        sendDiscoveryRequest: async () => {},
        sendDiscoveryResponse: async () => {},
        sendEnvelope: async () => {},
      },
      { loadManager: saturatedLoad }
    );
    const epC = {
      messageId: 'ep-load-drop',
      senderDID: a.did,
      recipientDID: c.did,
      encryptedPayload: encryptBytes(new Uint8Array([1, 2]), c.boxPublicKey, a.boxSecretKey),
    };
    expect(
      await loadedNode.receiveEpidemic({ ...epC, ttl: 3, hops: [a.did], signature: signObject(epC, a.edSecretKey) })
    ).toBe('dropped');
    const epTtl1 = { ...epC, messageId: 'ep-ttl1' };
    expect(
      await loadedNode.receiveEpidemic({ ...epTtl1, ttl: 1, hops: [a.did], signature: signObject(epTtl1, a.edSecretKey) })
    ).toBe('dropped');

    // Offline node drops ACK; node without sendAck drops unowned reverse ACK
    loadedNode.setOnline(false);
    expect(loadedNode.receiveAck({ messageId: 'x', recipientDID: c.did, reversePath: [a.did], timestamp: new Date().toISOString(), signature: 's' })).toBe(false);
    loadedNode.setOnline(true);
    const ackCoreOther = { messageId: 'unowned-msg', recipientDID: c.did, timestamp: new Date().toISOString() };
    expect(
      loadedNode.receiveAck({
        ...ackCoreOther,
        reversePath: [b.did, a.did],
        signature: signObject(ackCoreOther, c.edSecretKey),
      })
    ).toBe(false);

    // PathDiscovery legacy core signature (without maxTtl), invalid DID, & duplicate reverse response dedupe
    const legCore = { requestId: 'req-leg', seekerDID: a.did, targetDID: c.did, timestamp: new Date(tNow).toISOString() };
    expect(
      pdA.verifyRequestCoreSignature({
        ...legCore,
        pathSoFar: [a.did],
        ttl: 3,
        signature: signObject(legCore, a.edSecretKey),
      })
    ).toBe(true);
    expect(pdA.verifyRequestCoreSignature({ ...legCore, seekerDID: 'bad', pathSoFar: [], ttl: 3, signature: 's' })).toBe(false);
    const revRespCore = { requestId: 'r-rev', path: [d.did, a.did, b.did, c.did], latency: 10, responderDID: b.did };
    const revResp = { ...revRespCore, reversePath: [a.did, d.did], signature: signObject(revRespCore, b.edSecretKey) };
    pdA.receiveDiscoveryResponse(revResp, tNow);
    pdA.receiveDiscoveryResponse(revResp, tNow + 100); // deduped

    // Onion corrupt binary hop frame (hopLen = 0) & legacy missing senderSignature
    const badHopFrame = sealBox(new Uint8Array([0x48, 0x50, 0x00, 0x00, 0x01]), a.boxPublicKey);
    expect(
      unwrapOnionLayer(new TextEncoder().encode(JSON.stringify(badHopFrame)), {
        publicKey: a.boxPublicKey,
        secretKey: a.boxSecretKey,
      })
    ).toBeNull();
    const unsignedFinal = sealBox(
      new TextEncoder().encode(JSON.stringify({ type: 'final', senderDID: b.did, recipientDID: a.did, inner: 'AA==' })),
      a.boxPublicKey
    );
    expect(
      unwrapOnionLayer(new TextEncoder().encode(JSON.stringify(unsignedFinal)), {
        publicKey: a.boxPublicKey,
        secretKey: a.boxSecretKey,
      })
    ).toBeNull();

    // TopologyManager stale >60m announcement & maxHops=1 truncation
    const veryOldAnn = new NeighborAnnouncer(c, '/c').createAnnouncement([], 0, tNow - 70 * 60_000);
    expect(topo.processAnnouncement(veryOldAnn, tNow)).toBe(false);
    expect(topo.findAllPaths(a.did, d.did, 1)).toEqual([]);

    // Ratchet non-integer prevChainLen on epoch jump & epoch 0 -> 1 guard
    await rB.decrypt(pkt0);
    const repB = await rB.encrypt(new TextEncoder().encode('turn-b'));
    expect(await rA.decrypt({ ...repB, prevChainLen: 1.5 })).toBeNull();

    // CLI @file for recovery split/combine & vc verify
    const cliDir = await mkdtemp(join(tmpdir(), 'pdt-cli2-'));
    tempDirs.push(cliDir);
    const secPath = join(cliDir, 'sec.b64');
    await writeFile(secPath, Buffer.alloc(16, 3).toString('base64'), 'utf8');
    expect(await runCli(['recovery', 'split', `@${secPath}`, '3', '2'], { stdout: (s) => cliOut.push(s), stderr: (s) => cliErr.push(s) })).toBe(0);
    const shPath = join(cliDir, 'shares.json');
    await writeFile(shPath, cliOut.at(-1)!, 'utf8');
    expect(await runCli(['recovery', 'combine', `@${shPath}`], { stdout: (s) => cliOut.push(s), stderr: (s) => cliErr.push(s) })).toBe(0);
    expect(cliOut.at(-1)).toBe(Buffer.alloc(16, 3).toString('base64'));

    // 14. TransportManagerLinkAdapter stale hello & malformed envelope catch + PlayDateNode unsigned/no-PoW snapshot + AdaptiveRouter unreachable target
    const lBus = new MemoryBroadcastBus();
    const lTm = new TransportManager();
    const lBc = new BroadcastChannelTransport(a.did, { bus: lBus, useNativeBroadcastChannel: false });
    lTm.registerTransport(lBc);
    const lAdapter = new TransportManagerLinkAdapter(a, lTm);
    lAdapter.attachNode(loadedNode);
    lAdapter.registerPeerAddress(a.did, 'self-ignored');
    lAdapter.registerPeerAddress('bad-did', 'bad-ignored');
    await lAdapter.syncPeers();
    const staleHelloCore = { did: b.did, address: 'addr-b', timestamp: new Date(Date.now() - 600_000).toISOString() };
    lBus.post('playdate-mesh-local', {
      kind: 'data',
      from: 'addr-b',
      to: a.did,
      dataBase64: Buffer.from(JSON.stringify({ type: 'link_hello', ...staleHelloCore, signature: signObject(staleHelloCore, b.edSecretKey) })).toString('base64'),
    });
    lBus.post('playdate-mesh-local', {
      kind: 'data',
      from: 'addr-b',
      to: a.did,
      dataBase64: Buffer.from(JSON.stringify({ type: 'envelope', env: { payloadBase64: '%%%bad%%%' } })).toString('base64'),
    });
    await new Promise((r) => setTimeout(r, 20));
    lBc.close();

    // PlayDateNode exportSnapshot without PoW registration + MeshNode excluded signer/responder/duplicate epidemic
    const noPowSnap = pdNode.exportSnapshot();
    expect(noPowSnap.registration).toBeUndefined();
    const trustStrict = new TrustScoreManager();
    trustStrict.flagRoutePoisoning(c.did);
    pdNode.mesh.configurePolicies({ trustManager: trustStrict });
    pdNode.mesh.receiveDiscoveryResponse({ requestId: 'x', path: [a.did, c.did], latency: 1, responderDID: c.did, signature: 's' });
    expect(await pdNode.mesh.receiveEnvelope({ messageId: 'm', senderId: 's', recipientId: 'r', hopPath: [], ttl: 1, timestamp: '', signerDID: c.did, signature: 's', payload: new Uint8Array(), payloadSize: 0 })).toBe('dropped');
    // Duplicate epidemic dropped on second receipt
    const epDup = { messageId: 'ep-dup-1', senderDID: b.did, recipientDID: d.did, encryptedPayload: encryptBytes(new Uint8Array([1]), d.boxPublicKey, b.boxSecretKey) };
    const epDupPkt = { ...epDup, ttl: 3, hops: [b.did], signature: signObject(epDup, b.edSecretKey) };
    expect(await pdNode.mesh.receiveEpidemic(epDupPkt)).toBe('carried');
    expect(await pdNode.mesh.receiveEpidemic(epDupPkt)).toBe('dropped');

    // AdaptiveRouter hasEclipseResistance with unreachable target & unreachable intermediate
    topo.pruneStaleNodes(tNow + 15 * 60_000);
    expect(ar.hasEclipseResistance(a.did, d.did, 1)).toBe(false);
  });
});
