import { describe, it, expect } from 'vitest';
import {
  createIdentity,
  PADDING_BUCKETS,
  padToBucket,
  unpadFromBucket,
  TopicMesh,
  GossipNamingDHT,
  NameRegistry,
  NameResolver,
  createCapabilityAd,
  verifyCapabilityAd,
  negotiateCapabilities,
  TcpMeshPeer,
  generateTestVectors,
  TamperEvidentAuditLog,
} from '../../src/index.js';
import { runCli } from '../../src/cli.js';

describe('PlayDateTech v1.2.0 Mesh Overlays, Padding, PubSub, Gossip DHT, TcpMesh, Vectors & CLI', () => {
  it('Uniform packet padding: pads tiny/medium/large messages identically to buckets and rejects malformed frames', () => {
    const tiny = padToBucket(new Uint8Array(5).fill(1));
    const small = padToBucket(new Uint8Array(100).fill(2));
    const med = padToBucket(new Uint8Array(500).fill(3));
    const jumbo = padToBucket(new Uint8Array(55_000).fill(4));

    expect(tiny.length).toBe(PADDING_BUCKETS[0]);
    expect(small.length).toBe(PADDING_BUCKETS[0]);
    expect(med.length).toBe(PADDING_BUCKETS[1]);
    expect(jumbo.length).toBeGreaterThan(PADDING_BUCKETS[4]);

    expect(unpadFromBucket(tiny)).toEqual(new Uint8Array(5).fill(1));
    expect(unpadFromBucket(med)).toEqual(new Uint8Array(500).fill(3));
    expect(unpadFromBucket(jumbo)).toEqual(new Uint8Array(55_000).fill(4));

    expect(unpadFromBucket(new Uint8Array(2))).toBeNull();
    expect(unpadFromBucket(new Uint8Array([0, 0, 0, 0, 0, 0]))).toBeNull();
    const corruptLen = new Uint8Array([0x50, 0x44, 0, 1, 0, 0, 1, 2]);
    expect(unpadFromBucket(corruptLen)).toBeNull();
  });

  it('TopicMesh Pub/Sub & GossipNamingDHT & Capability Negotiation', async () => {
    const aId = createIdentity();
    const bId = createIdentity();
    const cId = createIdentity();

    const peers = new Map<string, TopicMesh>();
    const makeFwd = (me: string, neighbors: string[]) => ({
      getPeers: () => neighbors,
      forwardPubSub: async (peerDID: string, msg: Parameters<TopicMesh['receive']>[0]) => {
        await peers.get(peerDID)?.receive(msg, me);
      },
    });

    const mA = new TopicMesh(aId, makeFwd(aId.did, [bId.did]));
    const mB = new TopicMesh(bId, makeFwd(bId.did, [aId.did, cId.did]));
    const mC = new TopicMesh(cId, makeFwd(cId.did, [bId.did]));
    peers.set(aId.did, mA);
    peers.set(bId.did, mB);
    peers.set(cId.did, mC);

    const gotC: string[] = [];
    const unsub = mC.subscribe('alerts', (payload) => gotC.push(new TextDecoder().decode(payload)));
    expect(mC.getSubscribedTopics()).toEqual(['alerts']);

    const published = await mA.publish('alerts', new TextEncoder().encode('Storm warning'));
    expect(gotC).toEqual(['Storm warning']);
    // Replay or forged drop cleanly
    expect(await mC.receive(published)).toBe('dropped');
    expect(await mC.receive({ ...published, messageId: 'new', signature: 'bad' })).toBe('dropped');
    unsub();
    expect(mC.getSubscribedTopics()).toEqual([]);

    // GossipNamingDHT replication across two isolated clusters
    const dht1 = new GossipNamingDHT();
    const dht2 = new GossipNamingDHT();
    await new NameRegistry(dht1).register(aId, 'alpha.playdate', '/mesh/alpha');

    const batch = dht1.exportGossipBatch();
    expect(await dht2.mergeGossipBatch(batch)).toBe(1);
    expect(await dht2.mergeGossipBatch(batch)).toBe(0); // deduplicated
    expect(await dht2.mergeGossipBatch([{ ...batch[0], signature: 'forged' }])).toBe(0);
    expect((await new NameResolver(dht2).resolve('alpha.playdate'))?.did).toBe(aId.did);

    // Capability Negotiation
    const ad1 = createCapabilityAd(aId, { protocolVersion: '1.2.0', maxFrameBytes: 65_536, supportsPadding: true });
    const ad2 = createCapabilityAd(bId, {
      protocolVersion: '1.1.0',
      supportedFeatures: ['onion-mesh', 'ratchet-v1'],
      maxFrameBytes: 32_768,
      supportsPadding: false,
    });
    expect(verifyCapabilityAd(ad1)).toBe(true);
    const negotiated = negotiateCapabilities(ad1, ad2)!;
    expect(negotiated.agreedVersion).toBe('1.1.0');
    expect(negotiated.commonFeatures).toEqual(['onion-mesh', 'ratchet-v1']);
    expect(negotiated.maxFrameBytes).toBe(32_768);
    expect(negotiated.usePadding).toBe(false);
    expect(negotiateCapabilities(ad1, { ...ad2, signature: 'bad' })).toBeNull();
  });

  it('TcpMeshPeer: real over-the-wire localhost TCP 3-node & 4-node multi-hop onion routing & signed ACK', async () => {
    const waitFor = async (cond: () => boolean, timeoutMs = 2000) => {
      const start = Date.now();
      while (!cond() && Date.now() - start < timeoutMs) {
        await new Promise((r) => setTimeout(r, 15));
      }
    };

    const pA = new TcpMeshPeer(createIdentity(), { discoveryTimeoutMs: 250 });
    const pB = new TcpMeshPeer(createIdentity(), { discoveryTimeoutMs: 250 });
    const pC = new TcpMeshPeer(createIdentity(), { discoveryTimeoutMs: 250 });
    const pD = new TcpMeshPeer(createIdentity(), { discoveryTimeoutMs: 250 });

    try {
      const addrB = await pB.listen(0, '127.0.0.1');
      const addrC = await pC.listen(0, '127.0.0.1');
      const addrD = await pD.listen(0, '127.0.0.1');

      await pA.connect(addrB.host, addrB.port);
      await pB.connect(addrC.host, addrC.port);
      await pC.connect(addrD.host, addrD.port);
      await new Promise((r) => setTimeout(r, 30));

      const deliveredC: string[] = [];
      const deliveredD: string[] = [];
      const acks: string[] = [];
      pC.node.onMessage((from, payload) => {
        deliveredC.push(`${from}:${new TextDecoder().decode(payload)}`);
      });
      pD.node.onMessage((from, payload) => {
        deliveredD.push(`${from}:${new TextDecoder().decode(payload)}`);
      });
      pA.node.onAck((ack) => acks.push(ack.messageId));

      // 3-node (2-hop) A -> B -> C with reverse-routed signed ACK C -> B -> A
      const res3 = await pA.node.send(new TextEncoder().encode('Hello over live TCP mesh'), pC.identity.did);
      expect(res3.status).toBe('forwarded');
      expect(res3.hopPath).toEqual([pB.identity.did, pC.identity.did]);

      await waitFor(() => deliveredC.length === 1 && acks.includes(res3.messageId));
      expect(deliveredC).toEqual([`${pA.identity.did}:Hello over live TCP mesh`]);
      expect(acks).toContain(res3.messageId);

      // 4-node (3-hop) A -> B -> C -> D (C has NO direct link to A; reverse-routes discovery & ACK!)
      const res4 = await pA.node.send(new TextEncoder().encode('4-hop live TCP message'), pD.identity.did);
      expect(res4.status).toBe('forwarded');
      expect(res4.hopPath).toEqual([pB.identity.did, pC.identity.did, pD.identity.did]);

      await waitFor(() => deliveredD.length === 1 && acks.includes(res4.messageId));
      expect(deliveredD).toEqual([`${pA.identity.did}:4-hop live TCP message`]);
      expect(acks).toContain(res4.messageId);
    } finally {
      await Promise.all([pA.close(), pB.close(), pC.close(), pD.close()]);
    }
  });

  it('Canonical test vectors & extended CLI commands (audit verify, recovery split/combine, vectors, benchmark)', async () => {
    const vectors = generateTestVectors();
    expect(vectors.signatureValid).toBe(true);
    expect(vectors.unpaddedMatch).toBe(true);
    expect(vectors.did.startsWith('did:key:z')).toBe(true);

    const out: string[] = [];
    const err: string[] = [];
    const io = { stdout: (s: string) => out.push(s), stderr: (s: string) => err.push(s) };

    const log = new TamperEvidentAuditLog();
    await log.append(createIdentity(), 'CLI_CHECK', { ok: true });
    expect(await runCli(['audit', 'verify', JSON.stringify(log.exportEntries())], io)).toBe(0);
    expect(await runCli(['audit', 'verify'], io)).toBe(1);

    const b64Secret = 'AQIDBAUGBwgJCgsMDQ4PEA==';
    expect(await runCli(['recovery', 'split', b64Secret, '4', '2'], io)).toBe(0);
    const shares = JSON.parse(out.at(-1)!);
    expect(shares).toHaveLength(4);
    expect(await runCli(['recovery', 'combine', JSON.stringify([shares[0], shares[3]])], io)).toBe(0);
    expect(out.at(-1)).toBe(b64Secret);
    expect(await runCli(['recovery', 'split'], io)).toBe(1);
    expect(await runCli(['recovery', 'combine'], io)).toBe(1);

    expect(await runCli(['vectors'], io)).toBe(0);
    expect(JSON.parse(out.at(-1)!).did).toBe(vectors.did);

    expect(await runCli(['benchmark'], io)).toBe(0);
    expect(JSON.parse(out.at(-1)!).status).toBe('ok');
  });
});
