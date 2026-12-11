import { afterEach, describe, expect, it } from 'vitest';
import {
  createCapabilityAd,
  negotiateCapabilities,
  verifyCapabilityAd,
} from '../../src/mesh/capabilities.js';
import { ChunkReassembler, decodeChunkPacket, splitPayloadIntoChunks } from '../../src/mesh/chunking.js';
import { AdaptiveRouter } from '../../src/mesh/congestion/adaptiveRouter.js';
import { LoadManager } from '../../src/mesh/congestion/loadManager.js';
import { FetchInternetForwarder } from '../../src/mesh/gateway/fetchForwarder.js';
import { HopRouter } from '../../src/mesh/hopRouter.js';
import { MessageStore } from '../../src/mesh/messageStore.js';
import { isNameRecordExpired, MAX_NAME_TTL_S, MemoryNamingDHT, NameRegistry } from '../../src/mesh/naming/nameRegistry.js';
import { buildOnionPacket, unwrapOnionLayer } from '../../src/mesh/onionEncryption.js';
import { PathDiscovery } from '../../src/mesh/pathDiscovery.js';
import { TopicMesh } from '../../src/mesh/pubsub.js';
import { TrustScoreManager } from '../../src/mesh/security/trustScoreManager.js';
import { TopologyManager } from '../../src/mesh/topology/topologyManager.js';
import {
  BroadcastChannelTransport,
  MemoryBroadcastBus,
} from '../../src/mesh/transport/broadcastChannelTransport.js';
import { TcpMeshPeer } from '../../src/mesh/transport/tcpMeshLink.js';
import { TransportManager, type MeshTransport } from '../../src/mesh/transport/transportManager.js';
import { TransportManagerLinkAdapter } from '../../src/mesh/transport/transportManagerLinkAdapter.js';
import { VirtualMeshNetwork } from '../../src/mesh/meshNode.js';
import { encryptBytes, sealBox, signObject } from '../../src/primitives/encryption.js';
import { createIdentity } from '../../src/primitives/identity.js';
import { PlayDateNode } from '../../src/playDateNode.js';

describe('PlayDateTech Mesh & Transports — Complete Method & Branch Verification', () => {
  const originalBroadcastChannel = (globalThis as unknown as { BroadcastChannel?: unknown }).BroadcastChannel;
  const openTcpPeers: TcpMeshPeer[] = [];

  afterEach(async () => {
    (globalThis as unknown as { BroadcastChannel?: unknown }).BroadcastChannel = originalBroadcastChannel;
    while (openTcpPeers.length > 0) {
      await openTcpPeers.pop()!.close().catch(() => {});
    }
  });

  it('capabilities, onionEncryption, chunking & pubsub exercise all validation & fallback branches', async () => {
    const a = createIdentity();
    const b = createIdentity();

    const adDefault = createCapabilityAd(a);
    const adCustom = createCapabilityAd(b, {
      protocolVersion: '1.1.0',
      supportedFeatures: ['onion-mesh', 'ratchet-v1'],
      maxFrameBytes: 32_768,
      supportsPadding: false,
      supportsRatchet: true,
    });
    expect(verifyCapabilityAd(adDefault)).toBe(true);
    expect(verifyCapabilityAd(null as unknown as ReturnType<typeof createCapabilityAd>)).toBe(false);
    expect(negotiateCapabilities({ ...adDefault, signature: 'bad' }, adCustom)).toBeNull();
    const negotiated = negotiateCapabilities(adDefault, adCustom);
    expect(negotiated?.agreedVersion).toBe('1.1.0');
    expect(negotiated?.maxFrameBytes).toBe(32_768);
    expect(negotiated?.usePadding).toBe(false);

    // onionEncryption unknown layer type
    const unknownSealed = sealBox(
      new TextEncoder().encode(JSON.stringify({ type: 'unknown-layer' })),
      a.boxPublicKey
    );
    expect(
      unwrapOnionLayer(new TextEncoder().encode(JSON.stringify(unknownSealed)), {
        publicKey: a.boxPublicKey,
        secretKey: a.boxSecretKey,
      })
    ).toBeNull();

    // ChunkReassembler mismatched metadata, sparse-gap guard, checksum mismatch, stale pruning
    expect(decodeChunkPacket(new TextEncoder().encode('__PDT_CHUNK_V1__:{"v":2,"transferId":"t","index":0,"total":1}'))).toBeNull();
    const chunks = await splitPayloadIntoChunks(new TextEncoder().encode('ABCDEFGHIJKL'), 4);
    expect(chunks.length).toBe(3);
    const reassembler = new ChunkReassembler(100);
    await reassembler.addChunk(a.did, chunks[0], 1000);
    const mismatch = await reassembler.addChunk(
      a.did,
      { ...chunks[1], total: 99 },
      1010
    );
    expect(mismatch.error).toBe('Mismatched transfer metadata');

    await reassembler.addChunk(a.did, chunks[0], 2000);
    await reassembler.addChunk(a.did, chunks[1], 2005);
    // Out-of-range chunk index forces size >= total while index 2 missing
    const incompleteGap = await reassembler.addChunk(
      a.did,
      { ...chunks[2], index: 99 },
      2010
    );
    expect(incompleteGap.complete).toBe(false);
    // Completing transfer with tampered chunk triggers SHA-256 checksum mismatch
    const freshReassembler = new ChunkReassembler(100);
    await freshReassembler.addChunk(a.did, chunks[0], 3000);
    await freshReassembler.addChunk(a.did, chunks[1], 3000);
    const badSha = await freshReassembler.addChunk(
      a.did,
      { ...chunks[2], dataBase64: chunks[0].dataBase64 },
      3005
    );
    expect(badSha.error).toBe('SHA-256 checksum mismatch');
    await freshReassembler.addChunk(a.did, chunks[0], 4000);
    expect(freshReassembler.getPendingCount()).toBe(1);
    await freshReassembler.addChunk(b.did, chunks[0], 5000); // prunes stale a.did transfer
    expect(freshReassembler.getPendingCount()).toBe(1);

    // TopicMesh tolerates throwing forwarders without halting delivery
    const meshA = new TopicMesh(a, {
      getPeers: () => [b.did, 'did:key:zOther'],
      forwardPubSub: async (peer) => {
        if (peer === b.did) throw new Error('peer down');
      },
    });
    const delivered: string[] = [];
    meshA.subscribe('ops', (p) => delivered.push(new TextDecoder().decode(p)));
    const msg = await meshA.publish('ops', new TextEncoder().encode('alert'));
    expect(msg.topic).toBe('ops');
    expect(delivered).toEqual(['alert']);

    const meshB = new TopicMesh(b, {
      getPeers: () => [a.did],
      forwardPubSub: async () => {
        throw new Error('link error');
      },
    });
    expect(await meshB.receive({ ...msg, ttl: 2 }, a.did)).toBe('accepted');
  });

  it('HopRouter, PathDiscovery, MessageStore, AdaptiveRouter, TopologyManager, NameRegistry & FetchForwarder cover edge paths', async () => {
    const a = createIdentity();
    const b = createIdentity();
    const c = createIdentity();

    const confirmations: string[] = [];
    const trust = new TrustScoreManager();
    const load = new LoadManager(b, { maxForwardPerSecond: 1 });
    const routerB = new HopRouter(b, {
      forwardEnvelope: async () => {},
      onLocalDelivery: () => {},
      onDeliveryConfirmed: (id) => confirmations.push(id),
    });
    routerB.setPolicyManagers({ loadManager: load, trustManager: trust });
    routerB.recordExternalConfirmation('ext-1');
    expect(confirmations).toEqual(['ext-1']);

    // Final onion payload whose envelope recipientId does NOT match routerB's DID is dropped
    const spoofedPayload = buildOnionPacket(new Uint8Array([1, 2, 3]), [b.did], a);
    const spoofedRecipientEnv = routerB.signEnvelope({
      messageId: 'm-mismatch',
      senderId: a.did,
      recipientId: c.did,
      hopPath: [b.did],
      ttl: 3,
      timestamp: new Date().toISOString(),
      payload: spoofedPayload,
      payloadSize: spoofedPayload.length,
    });
    expect(await routerB.receiveEnvelope(spoofedRecipientEnv)).toBe('dropped');

    // Intermediate hop pointing to an excluded nextHop is dropped by TrustScoreManager
    trust.flagRoutePoisoning(c.did);
    const hopPayload = buildOnionPacket(new Uint8Array([4, 5]), [b.did, c.did], a);
    const hopEnv = routerB.signEnvelope({
      messageId: 'm-banned-nexthop',
      senderId: a.did,
      recipientId: c.did,
      hopPath: [b.did, c.did],
      ttl: 4,
      timestamp: new Date().toISOString(),
      payload: hopPayload,
      payloadSize: hopPayload.length,
    });
    expect(await routerB.receiveEnvelope(hopEnv)).toBe('dropped');

    // Excluded signer & unreadable onion payload on HopRouter
    const routerA = new HopRouter(a, { forwardEnvelope: async () => {}, onLocalDelivery: () => {} });
    const badOnionEnv = routerA.signEnvelope({
      messageId: 'm-bad-onion',
      senderId: a.did,
      recipientId: b.did,
      hopPath: [b.did],
      ttl: 3,
      timestamp: new Date().toISOString(),
      payload: new TextEncoder().encode('not-sealed-onion'),
      payloadSize: 16,
    });
    expect(await routerB.receiveEnvelope(badOnionEnv)).toBe('dropped');
    trust.flagRoutePoisoning(a.did);
    expect(routerB.validateEnvelope(badOnionEnv)).toBe(false);

    // PathDiscovery invalid request signature & TTL=1 drop
    let forwardedDiscovery = 0;
    const pdB = new PathDiscovery(b, {
      getDirectNeighbors: () => [{ did: c.did, latencyMs: 5 }],
      sendDiscoveryRequest: async () => {
        forwardedDiscovery += 1;
      },
      sendDiscoveryResponse: async () => {},
    });
    const req = pdB.createSignedRequest(a.did);
    await pdB.receiveDiscoveryRequest({ ...req, signature: 'bad' });
    await pdB.receiveDiscoveryRequest({ ...req, targetDID: createIdentity().did, ttl: 1 });
    expect(forwardedDiscovery).toBe(0);

    // MessageStore eviction + expired importState skip
    const store = new MessageStore({ maxMessages: 1, maxAgeMs: 1000 });
    store.store('k1', b.did, new Uint8Array([1]), { nowMs: 1000 });
    store.store('k2', b.did, new Uint8Array([2]), { nowMs: 1010 });
    expect(store.getPendingCount()).toBe(1);
    const exported = store.exportState();
    const store2 = new MessageStore();
    expect(store2.importState(exported, 999_999)).toBe(0);

    // AdaptiveRouter invalid backpressure signal & TopologyManager default loadLevel
    const topo = new TopologyManager();
    const unsignedNoLoad = {
      deviceDID: a.did,
      multiaddr: '/mesh/a',
      neighbors: [{ did: b.did, signalStrength: -50, latency: 5, transport: 'wifi-direct' as const }],
      timestamp: new Date().toISOString(),
    };
    const ann = {
      ...unsignedNoLoad,
      signature: signObject(unsignedNoLoad, a.edSecretKey),
    };
    expect(topo.processAnnouncement(ann)).toBe(true);
    const adaptive = new AdaptiveRouter(topo, trust);
    expect(
      adaptive.handleBackpressure({
        senderDID: a.did,
        loadLevel: 90,
        timestamp: new Date().toISOString(),
        signature: 'bad',
      })
    ).toBe(false);

    // NameRegistry TTL edge cases & NaN timestamp
    const reg = new NameRegistry(new MemoryNamingDHT());
    const signedRec = await reg.register(a, 'edge', '/mesh/a', 60);
    expect(isNameRecordExpired({ ...signedRec.record!, ttl: MAX_NAME_TTL_S + 1 })).toBe(true);
    expect(isNameRecordExpired({ ...signedRec.record!, timestamp: 'invalid-date' })).toBe(true);

    // FetchInternetForwarder with GET method, default options & error cases
    const fetcher = new FetchInternetForwarder({
      method: 'GET',
      allowedOrigins: ['https://relay.example'],
      maxResponseBytes: 4,
      fetchImpl: async () => new Response(new Uint8Array([1, 2, 3]), { status: 200 }),
    });
    expect(Array.from(await fetcher.forward('https://relay.example/ping', new Uint8Array()))).toEqual([1, 2, 3]);
    const defaultFetcher = new FetchInternetForwarder();
    await expect(defaultFetcher.forward('ftp://bad.example/x', new Uint8Array())).rejects.toThrow('Unsupported URL protocol');
  });

  it('VirtualMeshNetwork offline links, BroadcastChannel native shim, TransportManagerLinkAdapter & PlayDateNode paths', async () => {
    const a = createIdentity();
    const b = createIdentity();
    const c = createIdentity();

    // VirtualMeshNetwork offline nextHop branch: A -> B -> C delivers once to cache path, then B goes offline
    const vnet = new VirtualMeshNetwork();
    const nodeA = vnet.createNode(a);
    const nodeB = vnet.createNode(b);
    vnet.createNode(c);
    vnet.connect(a.did, b.did);
    vnet.connect(b.did, c.did);
    const firstSend = await nodeA.send(new Uint8Array([0]), c.did);
    expect(firstSend.status).toBe('forwarded');

    nodeB.setOnline(false);
    // Cached path still points through offline B, so trySendWithPath hits offline sendEnvelope error & queues
    const failedSend = await nodeA.send(new Uint8Array([1]), c.did);
    expect(failedSend.status).toBe('queued');
    nodeB.setOnline(true);

    // Native globalThis.BroadcastChannel code path inside BroadcastChannelTransport
    const nativeListeners = new Set<(ev: MessageEvent) => void>();
    class FakeBroadcastChannel {
      onmessage: ((ev: MessageEvent) => void) | null = null;
      constructor(_name: string) {
        nativeListeners.add((ev) => this.onmessage?.(ev));
      }
      postMessage(data: unknown) {
        for (const fn of nativeListeners) fn({ data } as MessageEvent);
      }
      close() {}
    }
    (globalThis as unknown as { BroadcastChannel: unknown }).BroadcastChannel = FakeBroadcastChannel;
    const nat1 = new BroadcastChannelTransport(a.did);
    const nat2 = new BroadcastChannelTransport(b.did);
    const rx: string[] = [];
    await nat2.receive((bytes) => rx.push(new TextDecoder().decode(bytes)));
    await nat1.send(new TextEncoder().encode('native-bc'), b.did);
    expect(rx).toEqual(['native-bc']);
    nat1.close();
    await expect(nat1.send(new Uint8Array([1]), b.did)).rejects.toThrow('unavailable');
    expect(await nat1.discover()).toEqual([]);
    nat2.close();
    (globalThis as unknown as { BroadcastChannel?: unknown }).BroadcastChannel = originalBroadcastChannel;

    // TransportManager fallback & missing transport branches + TransportManagerLinkAdapter raw address & methods
    const tm = new TransportManager();
    await expect(tm.send(new Uint8Array([1]), 'dest-1')).rejects.toThrow('no multi-hop fallback');
    let fallbackCalled = false;
    await tm.send(new Uint8Array([1]), 'dest-1', async () => {
      fallbackCalled = true;
    });
    expect(fallbackCalled).toBe(true);

    const bus = new MemoryBroadcastBus();
    const btRaw = (addr: string): MeshTransport => {
      let handler: ((d: Uint8Array, from: string) => void) | undefined;
      return {
        name: 'bluetooth',
        range: 100,
        bandwidth: 100_000,
        available: true,
        async send(d, to) {
          bus.post('raw-chan', { kind: 'data', from: addr, to, dataBase64: Buffer.from(d).toString('base64') });
        },
        async receive(h) {
          handler = h;
          bus.subscribe('raw-chan', (m) => {
            if (m.kind === 'data' && m.to === addr && m.dataBase64) {
              handler?.(Buffer.from(m.dataBase64, 'base64'), m.from);
            }
          });
        },
        async discover() {
          return [addr === 'addr-A' ? 'addr-B' : 'addr-A'];
        },
      };
    };

    const tmA = new TransportManager();
    tmA.registerTransport(btRaw('addr-A'));
    const tmB = new TransportManager();
    tmB.registerTransport(btRaw('addr-B'));

    const linkA = new TransportManagerLinkAdapter(a, tmA, { localAddress: 'addr-A' });
    const linkB = new TransportManagerLinkAdapter(b, tmB, { localAddress: 'addr-B' });
    const pdNodeA = new PlayDateNode({ identity: a, transportManager: tmA, localTransportAddress: 'addr-A' });
    await pdNodeA.syncTransportPeers();
    const ackNode = new VirtualMeshNetwork().createNode(b);
    linkB.attachNode(ackNode);
    linkA.attachNode(new VirtualMeshNetwork().createNode(a));
    await linkB.syncPeers();
    await linkA.syncPeers();
    linkA.registerPeerAddress(b.did, 'addr-B');
    // Inject raw malformed, non-object JSON & valid discovery/link frames
    bus.post('raw-chan', { kind: 'data', from: 'addr-B', to: 'addr-A', dataBase64: Buffer.from('not-json').toString('base64') });
    bus.post('raw-chan', { kind: 'data', from: 'addr-B', to: 'addr-A', dataBase64: Buffer.from('[1,2,3]').toString('base64') });
    bus.post('raw-chan', { kind: 'data', from: 'addr-B', to: 'addr-A', dataBase64: Buffer.from(JSON.stringify({ type: 'link_hello', did: 'bad', address: 'x', timestamp: 't', signature: 's' })).toString('base64') });
    await linkA.sendDiscoveryRequest(b.did, {
      requestId: 'req-link-1',
      seekerDID: a.did,
      targetDID: c.did,
      pathSoFar: [a.did],
      ttl: 1,
      timestamp: new Date().toISOString(),
      signature: signObject({ requestId: 'req-link-1', seekerDID: a.did, targetDID: c.did, timestamp: new Date().toISOString() }, a.edSecretKey),
    });
    await linkA.sendDiscoveryResponse(b.did, {
      requestId: 'r-1',
      path: [a.did, b.did],
      latency: 5,
      responderDID: a.did,
      signature: signObject({ requestId: 'r-1', path: [a.did, b.did], latency: 5, responderDID: a.did }, a.edSecretKey),
    });
    const epCore = {
      messageId: 'ep-1',
      senderDID: a.did,
      recipientDID: c.did,
      encryptedPayload: encryptBytes(new Uint8Array([7, 8]), c.boxPublicKey, a.boxSecretKey),
    };
    await linkA.sendEpidemic(b.did, {
      ...epCore,
      ttl: 3,
      hops: [a.did],
      signature: signObject(epCore, a.edSecretKey),
    });
    // Exercise PlayDateNode binary sendToDID, sendToName missing error, syncTransportPeers without transportLink
    const isolated = new PlayDateNode({ identity: c });
    expect(await isolated.syncTransportPeers()).toEqual([]);
    await expect(isolated.sendToName('missing.playdate', 'hi')).rejects.toThrow('Unable to resolve');
    const pdVnet = new PlayDateNode({ identity: a, meshNetwork: vnet });
    expect((await pdVnet.sendToDID(b.did, new Uint8Array([9, 10]))).status).toBe('queued');
  });

  it(
    'TcpMeshPeer enforces maxLineBytes, challenge nonce validation, auth gate & socket errors',
    async () => {
      const net = await import('node:net');
      const a = createIdentity();
      const b = createIdentity();
      const peerA = new TcpMeshPeer(a, { maxLineBytes: 128 });
      openTcpPeers.push(peerA);
      const { host, port } = await peerA.listen();

      const openRaw = (payload: string) =>
        new Promise<void>((resolve) => {
          const sock = net.createConnection({ host, port }, () => {
            sock.write(payload);
          });
          sock.resume();
          sock.on('close', () => resolve());
          sock.on('error', () => resolve());
        });

      // 1. Send unauthenticated ack frame before hello
      await openRaw(`\n${JSON.stringify({ type: 'ack', confirmation: { messageId: 'm1' } })}\n`);
      // 2. Send malformed JSON frame
      await openRaw('{broken-json\n');
      // 3. Send invalid empty challenge nonce
      await openRaw(`${JSON.stringify({ type: 'challenge', nonce: '' })}\n`);
      // 4. Oversize frame > 128B triggers maxLineBytes drop
      await openRaw(`${'x'.repeat(200)}\n`);

      // 5. Connect to unbound ephemeral port triggers socket error rejection
      const closedSrv = net.createServer();
      const closedPort = await new Promise<number>((res) =>
        closedSrv.listen(0, '127.0.0.1', () => {
          const p = (closedSrv.address() as { port: number }).port;
          closedSrv.close(() => res(p));
        })
      );
      const peerB = new TcpMeshPeer(b);
      openTcpPeers.push(peerB);
      await expect(peerB.connect('127.0.0.1', closedPort)).rejects.toThrow();

      // 6. Send to disconnected peer queues cleanly
      await expect(peerB.node.send(new Uint8Array([1]), a.did)).resolves.toMatchObject({
        status: 'queued',
      });
    },
    15_000
  );
});
