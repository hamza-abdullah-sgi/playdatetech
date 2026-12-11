import { describe, it, expect } from 'vitest';
import {
  createIdentity,
  buildOnionPacket,
  unwrapOnionLayer,
  TopologyManager,
  NeighborAnnouncer,
  LoadManager,
  AdaptiveRouter,
  MessageStore,
  VirtualMeshNetwork,
  mineDIDRegistration,
  verifyDIDRegistration,
  PROOF_OF_WORK_DIFFICULTY,
  STORE_LIMITS,
} from '../../src/index.js';

describe('PlayDateTech Performance & Stress Suite', () => {
  it('routes a payload across the maximum 7-hop onion chain within performance budget', () => {
    const sender = createIdentity();
    const nodes = Array.from({ length: 7 }, () => createIdentity());
    const hopPath = nodes.map((n) => n.did);
    const payload = new TextEncoder().encode('7-hop deep mesh payload');

    const start = performance.now();
    const packet = buildOnionPacket(payload, hopPath, sender);
    let current = packet;

    for (let i = 0; i < nodes.length - 1; i++) {
      const layer = unwrapOnionLayer(current, {
        publicKey: nodes[i].boxPublicKey,
        secretKey: nodes[i].boxSecretKey,
      });
      expect(layer).not.toBeNull();
      expect(layer!.isFinal).toBe(false);
      if (layer && !layer.isFinal) {
        expect(layer.nextHop).toBe(nodes[i + 1].did);
        current = layer.nextPayload;
      }
    }

    const final = unwrapOnionLayer(current, {
      publicKey: nodes[6].boxPublicKey,
      secretKey: nodes[6].boxSecretKey,
    });
    const elapsedMs = performance.now() - start;

    expect(final?.isFinal).toBe(true);
    if (final?.isFinal) {
      expect(final.senderDID).toBe(sender.did);
      expect(final.payload).toEqual(payload);
    }
    expect(elapsedMs).toBeLessThan(2000);
  });

  it('computes adaptive paths across a 60-node topology with congestion avoidance under 500ms', () => {
    const count = 60;
    const ids = Array.from({ length: count }, () => createIdentity());
    const topo = new TopologyManager();

    // Build ring + chord shortcuts (+1, +4, +5) so uncongested alternate <= 7 hops exists
    for (let i = 0; i < count; i++) {
      const next1 = ids[(i + 1) % count].did;
      const chord4 = ids[(i + 4) % count].did;
      const chord5 = ids[(i + 5) % count].did;
      const ann = new NeighborAnnouncer(ids[i], `/node/${i}`).createAnnouncement([
        { did: next1, signalStrength: 90, latency: 10, transport: 'wifi-direct' },
        { did: chord4, signalStrength: 85, latency: 12, transport: 'wifi-direct' },
        { did: chord5, signalStrength: 85, latency: 15, transport: 'wifi-direct' },
      ]);
      topo.processAnnouncement(ann);
    }

    const router = new AdaptiveRouter(topo);
    // Congest node 5 along the 4-hop shortcut (0->5->10->15->20); expects 5-hop uncongested bypass
    const lm5 = new LoadManager(ids[5], { maxQueueDepth: 10 });
    lm5.setQueueDepth(9);
    router.handleBackpressure(lm5.createBackpressureSignal());

    const start = performance.now();
    const path = router.selectOptimalPath(ids[0].did, ids[20].did);
    const elapsedMs = performance.now() - start;

    expect(path).not.toBeNull();
    expect(path![path!.length - 1]).toBe(ids[20].did);
    expect(path!.includes(ids[5].did)).toBe(false);
    expect(elapsedMs).toBeLessThan(500);
  });

  it('mines and verifies full default difficulty (4 leading hex zeros) DID Proof-of-Work', async () => {
    const id = createIdentity();
    const reg = await mineDIDRegistration(id, PROOF_OF_WORK_DIFFICULTY);
    expect(reg.hash.startsWith('0'.repeat(PROOF_OF_WORK_DIFFICULTY))).toBe(true);
    expect(await verifyDIDRegistration(reg, PROOF_OF_WORK_DIFFICULTY)).toBe(true);
  }, 45_000);

  it('handles MessageStore saturation (250 x 64KB payloads) with strict bounds and full flush', async () => {
    const store = new MessageStore({ baseRetryIntervalMs: 1 });
    const maxChunk = new Uint8Array(STORE_LIMITS.maxMessageSize).fill(7);
    const overLimit = new Uint8Array(STORE_LIMITS.maxMessageSize + 1);

    expect(() => store.store('too-big', 'did:key:r', overLimit)).toThrow(/size limit/i);

    const t0 = 10_000;
    for (let i = 0; i < 250; i++) {
      store.store(`msg-${i}`, 'did:key:r', maxChunk, { nowMs: t0 + i });
    }

    expect(store.getPendingCount()).toBe(STORE_LIMITS.maxMessages);
    expect(store.getPendingMessages()[0].messageId).toBe('msg-150');

    const { delivered, stillPending } = await store.retryPending(async () => true, {
      nowMs: t0 + 1000,
    });
    expect(delivered).toHaveLength(STORE_LIMITS.maxMessages);
    expect(stillPending).toBe(0);
  });

  it('delivers a 50-message concurrent burst across a 10-node mesh without data loss', async () => {
    const net = new VirtualMeshNetwork();
    const nodes = Array.from({ length: 10 }, () => net.createNode(createIdentity()));
    for (let i = 0; i < 9; i++) {
      net.connect(nodes[i].identity.did, nodes[i + 1].identity.did, 5);
    }
    // Cross-links for multipath
    net.connect(nodes[0].identity.did, nodes[3].identity.did, 8);
    net.connect(nodes[3].identity.did, nodes[6].identity.did, 8);
    net.connect(nodes[6].identity.did, nodes[9].identity.did, 8);

    const received: string[] = [];
    nodes[9].onMessage((_sender, payload) => {
      received.push(new TextDecoder().decode(payload));
    });

    await Promise.all(
      Array.from({ length: 50 }, (_, i) =>
        nodes[0].send(new TextEncoder().encode(`burst-${i}`), nodes[9].identity.did)
      )
    );

    expect(received).toHaveLength(50);
    expect(new Set(received).size).toBe(50);
  });
});
