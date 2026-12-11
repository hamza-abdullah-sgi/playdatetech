import { describe, it, expect, vi, afterEach } from 'vitest';
import {
  createIdentity,
  didToPublicKey,
  unwrapOnionLayer,
  decryptBytes,
  openSealedBox,
  verifyBytesWithDID,
  verifyVerifiableCredential,
  CRDTSyncDoc,
  EncryptedLocalStorage,
  canRunRelayServer,
  LoadManager,
  AdaptiveRouter,
  TopologyManager,
  NeighborAnnouncer,
  TrustScoreManager,
} from '../../src/index.js';

function pseudoRandomBytes(seed: number, length: number): Uint8Array {
  const out = new Uint8Array(length);
  let state = seed >>> 0;
  for (let i = 0; i < length; i++) {
    state = (state * 1664525 + 1013904223) >>> 0;
    out[i] = (state >>> 24) & 0xff;
  }
  return out;
}

describe('PlayDateTech Property-Based, Fuzz & Environment Edge Suite', () => {
  afterEach(() => {
    delete (globalThis as any).localStorage;
    if ((globalThis as any).navigator && 'getBattery' in (globalThis as any).navigator) {
      delete (globalThis as any).navigator.getBattery;
    }
    vi.restoreAllMocks();
  });

  it('Property: CRDTSyncDoc merge satisfies commutativity, associativity, and idempotency across 30 randomized runs', () => {
    const keys = ['k0', 'k1', 'k2', 'k3', 'k4'];

    for (let trial = 0; trial < 30; trial++) {
      const a = new CRDTSyncDoc('did:key:actorA');
      const b = new CRDTSyncDoc('did:key:actorB');
      const c = new CRDTSyncDoc('did:key:actorC');

      const rnd = pseudoRandomBytes(trial + 1, 30);
      for (let step = 0; step < 10; step++) {
        const keyA = keys[rnd[step] % keys.length];
        const keyB = keys[rnd[step + 10] % keys.length];
        const keyC = keys[rnd[step + 20] % keys.length];

        if (rnd[step] % 4 === 0) a.delete(keyA);
        else a.set(keyA, `A-${trial}-${step}`);

        if (rnd[step + 10] % 4 === 0) b.delete(keyB);
        else b.set(keyB, `B-${trial}-${step}`);

        if (rnd[step + 20] % 4 === 0) c.delete(keyC);
        else c.set(keyC, `C-${trial}-${step}`);
      }

      // Order 1: A <- B <- C
      const r1 = new CRDTSyncDoc('did:key:r1');
      r1.loadAndMerge(a.save());
      r1.loadAndMerge(b.save());
      r1.loadAndMerge(c.save());

      // Order 2: C <- B <- A (plus repeated idempotent merge)
      const r2 = new CRDTSyncDoc('did:key:r2');
      r2.loadAndMerge(c.save());
      r2.loadAndMerge(b.save());
      r2.loadAndMerge(a.save());
      r2.loadAndMerge(b.save());

      expect(r1.toObject()).toEqual(r2.toObject());
    }
  });

  it('Fuzz: 100 random malformed inputs never crash decoders/verifiers and always fail closed', () => {
    const alice = createIdentity();

    for (let i = 0; i < 100; i++) {
      const fuzzBytes = pseudoRandomBytes(i + 100, (i % 64) + 1);
      const fuzzStr = new TextDecoder().decode(fuzzBytes);

      expect(
        unwrapOnionLayer(fuzzBytes, {
          publicKey: alice.boxPublicKey,
          secretKey: alice.boxSecretKey,
        })
      ).toBeNull();

      expect(
        decryptBytes(
          { ciphertext: fuzzStr, nonce: fuzzStr },
          alice.boxPublicKey,
          alice.boxSecretKey
        )
      ).toBeNull();

      expect(
        openSealedBox(
          { ephemeralPublicKey: fuzzStr, ciphertext: fuzzStr, nonce: fuzzStr },
          alice.boxSecretKey
        )
      ).toBeNull();

      expect(verifyBytesWithDID(fuzzBytes, fuzzStr, alice.did)).toBe(false);
      expect(() => didToPublicKey(`did:key:z${fuzzStr}`)).toThrow();
      expect(
        verifyVerifiableCredential({
          '@context': ['https://www.w3.org/2018/credentials/v1'],
          id: 'urn:uuid:fuzz',
          type: ['VerifiableCredential'],
          issuer: alice.did,
          issuanceDate: new Date().toISOString(),
          credentialSubject: { id: alice.did },
          proof: {
            type: 'Ed25519Signature2020',
            created: new Date().toISOString(),
            verificationMethod: `${alice.did}#key-1`,
            proofPurpose: 'assertionMethod',
            proofValue: fuzzStr,
          },
        }).valid
      ).toBe(false);
    }
  });

  it('Environment globals: exercises default MemoryStorageBackend & browser global capabilityDetection paths', async () => {
    // Default constructor uses MemoryStorageBackend automatically
    const store = new EncryptedLocalStorage();
    await store.unlock('passphrase');
    await store.set('default-backend', { ok: true });
    expect(await store.get('default-backend')).toEqual({ ok: true });

    // Simulate browser globals (localStorage + navigator.getBattery) without CapabilityEnvironment overrides
    (globalThis as any).localStorage = {
      getItem: (k: string) => (k === 'relay_opt_out' ? 'false' : null),
    };
    const originalNav = globalThis.navigator;
    Object.defineProperty(globalThis, 'navigator', {
      configurable: true,
      value: {
        ...originalNav,
        getBattery: async () => ({ charging: true }),
      },
    });

    try {
      expect(
        await canRunRelayServer({
          checkPublicReachability: async () => true,
        })
      ).toBe(true);
    } finally {
      Object.defineProperty(globalThis, 'navigator', {
        configurable: true,
        value: originalNav,
      });
    }
  });

  it('Routing tie-breakers: AdaptiveRouter breaks equal-hop ties by loadLevel then trustScore', () => {
    const src = createIdentity();
    const hHighLoad = createIdentity();
    const hLowTrust = createIdentity();
    const hBest = createIdentity();
    const dst = createIdentity();

    const topo = new TopologyManager();
    const trust = new TrustScoreManager();
    const router = new AdaptiveRouter(topo, trust);

    topo.processAnnouncement(
      new NeighborAnnouncer(src, '/s').createAnnouncement([
        { did: hHighLoad.did, signalStrength: 90, latency: 10, transport: 'wifi-direct' },
        { did: hLowTrust.did, signalStrength: 90, latency: 10, transport: 'wifi-direct' },
        { did: hBest.did, signalStrength: 90, latency: 10, transport: 'wifi-direct' },
      ])
    );
    for (const h of [hHighLoad, hLowTrust, hBest]) {
      topo.processAnnouncement(
        new NeighborAnnouncer(h, '/h').createAnnouncement([
          { did: dst.did, signalStrength: 90, latency: 10, transport: 'wifi-direct' },
        ])
      );
    }

    const lm = new LoadManager(hHighLoad, { maxQueueDepth: 10 });
    lm.setQueueDepth(5); // 50% load (below 80% backpressure threshold, still higher load)
    router.handleBackpressure(lm.createBackpressureSignal());

    trust.recordMessageDrop(hLowTrust.did); // trust drops from 50 -> 35
    trust.recordRelaySuccess(hBest.did); // trust climbs from 50 -> 52

    expect(router.selectOptimalPath(src.did, dst.did)).toEqual([hBest.did, dst.did]);
  });
});

