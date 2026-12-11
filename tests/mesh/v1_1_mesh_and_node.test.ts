import { describe, it, expect } from 'vitest';
import {
  createIdentity,
  VirtualMeshNetwork,
  MemoryNamingDHT,
  NameRegistry,
  NameResolver,
  splitPayloadIntoChunks,
  encodeChunkPacket,
  decodeChunkPacket,
  ChunkReassembler,
  MessageStore,
  TrustScoreManager,
  TopologyManager,
  NeighborAnnouncer,
  FetchInternetForwarder,
  BroadcastChannelTransport,
  MemoryBroadcastBus,
  TransportManager,
  PlayDateNode,
  createRevocationEntry,
} from '../../src/index.js';

describe('PlayDateTech v1.1.0 Mesh, Naming, Transports, Snapshots & PlayDateNode Coordinator', () => {
  it('NameRegistry: signed ownership transfer, renewal by new owner, unauthorized blocking & early revocation', async () => {
    const dht = new MemoryNamingDHT();
    const registry = new NameRegistry(dht);
    const resolver = new NameResolver(dht);

    const alice = createIdentity();
    const bob = createIdentity();
    const squatter = createIdentity();

    expect((await registry.register(alice, 'team.playdate', '/mesh/a', 86_400, 1000)).registered).toBe(true);
    expect((await registry.transferName(squatter, 'team.playdate', squatter.did, '/bad', 86_400, 1500)).transferred).toBe(false);
    expect((await registry.revokeName(squatter, 'team.playdate', 1600)).revoked).toBe(false);

    // Alice transfers to Bob at t=2000
    expect((await registry.transferName(alice, 'team.playdate', bob.did, '/mesh/b', 86_400, 2000)).transferred).toBe(true);
    expect((await resolver.resolve('team.playdate', 2100))?.did).toBe(bob.did);

    // Bob renews and Alice loses authority
    expect((await registry.register(bob, 'team.playdate', '/mesh/b2', 86_400, 3000)).registered).toBe(true);
    expect((await registry.transferName(alice, 'team.playdate', alice.did, '/bad', 86_400, 3100)).transferred).toBe(false);

    // Snapshot round-trip
    const dht2 = new MemoryNamingDHT();
    dht2.importSnapshot(dht.exportSnapshot());
    expect((await new NameResolver(dht2).resolve('team.playdate', 3200))?.address).toBe('/mesh/b2');

    // Bob revokes early
    expect((await registry.revokeName(bob, 'team.playdate', 4000)).revoked).toBe(true);
    expect(await resolver.resolve('team.playdate', 4100, true)).toBeNull();
  });

  it('Chunking & MeshNode.sendLarge: splits >64KB payload across 3-hop mesh, reassembles & emits signed ACK', async () => {
    await expect(splitPayloadIntoChunks(new Uint8Array(10), 0)).rejects.toThrow();
    expect(decodeChunkPacket(new Uint8Array([1, 2, 3]))).toBeNull();
    expect(decodeChunkPacket(new TextEncoder().encode('__PDT_CHUNK_V1__:{bad'))).toBeNull();

    const smallReassembler = new ChunkReassembler(100);
    const chunks = await splitPayloadIntoChunks(new Uint8Array(120_000).fill(42), 45_000);
    expect(decodeChunkPacket(encodeChunkPacket(chunks[0]))?.transferId).toBe(chunks[0].transferId);
    expect(chunks.length).toBe(3);

    // Out of order reassembly + checksum tampering + metadata mismatch + pruning
    expect((await smallReassembler.addChunk('did:key:s', chunks[2], 100)).complete).toBe(false);
    expect((await smallReassembler.addChunk('did:key:s', { ...chunks[1], total: 99 }, 100)).error).toMatch(/Mismatched/);
    await smallReassembler.addChunk('did:key:stale', chunks[0], 100);
    expect(smallReassembler.getPendingCount()).toBe(1);
    await smallReassembler.addChunk('did:key:other', chunks[0], 500); // prunes stale
    expect(smallReassembler.getPendingCount()).toBe(1);

    // Full multi-hop large payload + ACK over VirtualMeshNetwork
    const net = new VirtualMeshNetwork();
    const sender = net.createNode(createIdentity());
    const relay = net.createNode(createIdentity());
    const receiver = net.createNode(createIdentity());
    net.connect(sender.identity.did, relay.identity.did, 5);
    net.connect(relay.identity.did, receiver.identity.did, 5);

    const received: Uint8Array[] = [];
    const acks: string[] = [];
    receiver.onMessage((_from, payload) => received.push(payload));
    sender.onAck((ack) => acks.push(ack.messageId));

    const bigData = new Uint8Array(110_000);
    for (let i = 0; i < bigData.length; i++) bigData[i] = i % 251;

    const res = await sender.sendLarge(bigData, receiver.identity.did);
    expect(res.chunkCount).toBe(3);
    expect(received).toHaveLength(1);
    expect(received[0]).toEqual(bigData);
    expect(acks).toHaveLength(3);
    expect(sender.getAck(res.results[0].messageId)?.recipientDID).toBe(receiver.identity.did);
    expect(sender.receiveAck({ ...sender.getAck(res.results[0].messageId)!, signature: 'bad' })).toBe(false);
  });

  it('Epidemic DTN routing: delivers disconnected opt-in message via mobile carrier even after sender goes offline', async () => {
    const net = new VirtualMeshNetwork();
    const a = net.createNode(createIdentity());
    const carrierB = net.createNode(createIdentity());
    const c = net.createNode(createIdentity());

    // Initially A and C are partitioned; only A <-> carrierB exists
    net.connect(a.identity.did, carrierB.identity.did, 10);

    const deliveredToC: string[] = [];
    c.onMessage((from, payload) => {
      deliveredToC.push(`${from}:${new TextDecoder().decode(payload)}`);
    });

    const queued = await a.send(new TextEncoder().encode('SOS Sector 9'), c.identity.did, {
      epidemicFallback: true,
    });
    expect(queued.status).toBe('queued');

    // A retries while connected only to carrierB -> hands off epidemic packet to carrierB
    await a.retryQueuedMessages();
    expect(carrierB.getCarriedEpidemicCount()).toBe(1);

    // A disconnects completely; carrierB walks into range of C and flushes
    net.disconnect(a.identity.did, carrierB.identity.did);
    a.setOnline(false);
    net.connect(carrierB.identity.did, c.identity.did, 10);
    await carrierB.retryQueuedMessages();

    expect(deliveredToC).toEqual([`${a.identity.did}:SOS Sector 9`]);
    expect(carrierB.getCarriedEpidemicCount()).toBe(0);
  });

  it('FetchInternetForwarder & BroadcastChannelTransport: software-only gateway and bus mesh', async () => {
    const forwarder = new FetchInternetForwarder({
      allowedOrigins: ['https://api.example.org'],
      maxResponseBytes: 32,
      fetchImpl: async (url) => {
        if (String(url).includes('fail')) return new Response('err', { status: 502 });
        if (String(url).includes('huge')) return new Response('x'.repeat(100), { status: 200 });
        return new Response('ok-bytes', { status: 200 });
      },
    });

    await expect(forwarder.forward('ftp://api.example.org/x', new Uint8Array())).rejects.toThrow(/Unsupported/);
    await expect(forwarder.forward('https://evil.org/x', new Uint8Array())).rejects.toThrow(/allowlist/);
    await expect(forwarder.forward('https://api.example.org/fail', new Uint8Array())).rejects.toThrow(/502/);
    await expect(forwarder.forward('https://api.example.org/huge', new Uint8Array())).rejects.toThrow(/exceeds limit/);

    const ok = await forwarder.forward('https://api.example.org/ping', new Uint8Array([1, 2]));
    expect(new TextDecoder().decode(ok)).toBe('ok-bytes');

    // BroadcastChannelTransport with MemoryBroadcastBus
    const bus = new MemoryBroadcastBus();
    const tA = new BroadcastChannelTransport('addr-a', { bus, useNativeBroadcastChannel: false });
    const tB = new BroadcastChannelTransport('addr-b', { bus, useNativeBroadcastChannel: false });

    const inbox: Array<{ from: string; msg: string }> = [];
    await tB.receive((data, from) => inbox.push({ from, msg: new TextDecoder().decode(data) }));
    expect(await tA.discover()).toContain('addr-b');

    const tm = new TransportManager();
    tm.registerTransport(tA);
    await tm.send(new Uint8Array(12_000).fill(5), 'addr-b');
    expect(inbox).toHaveLength(1);
    expect(inbox[0].from).toBe('addr-a');

    tA.close();
    expect(await tA.discover()).toEqual([]);
    await expect(tA.send(new Uint8Array(4), 'addr-b')).rejects.toThrow(/unavailable/);
  });

  it('PlayDateNode unified coordinator & state snapshots: full stack + snapshot restore across restarts', async () => {
    const net = new VirtualMeshNetwork();
    const namingDHT = new MemoryNamingDHT();
    const alice = new PlayDateNode({ meshNetwork: net, namingDHT });
    const bob = new PlayDateNode({ meshNetwork: net, namingDHT });
    net.connect(alice.identity.did, bob.identity.did, 8);

    await alice.unlockVault();
    await alice.mineAdmissionPoW(2);
    expect(alice.getRegistration()?.hash.startsWith('00')).toBe(true);
    await alice.registerName('alice.playdate');
    await bob.registerName('bobby.playdate');
    expect((await alice.resolveName('bobby.playdate'))?.did).toBe(bob.identity.did);

    const received: string[] = [];
    const receivedBytes: Uint8Array[] = [];
    const nodeAcks: string[] = [];
    alice.onAck((ack) => nodeAcks.push(ack.messageId));
    bob.onMessage((_from, payload) => {
      if (payload.length < 100) received.push(new TextDecoder().decode(payload));
      else receivedBytes.push(payload);
    });

    const sendRes = await alice.sendToName('bobby.playdate', 'Hello via PlayDateNode');
    expect(sendRes.resolvedDID).toBe(bob.identity.did);
    expect(received).toEqual(['Hello via PlayDateNode']);
    expect(nodeAcks.length).toBeGreaterThanOrEqual(1);
    expect(alice.mesh.exportPayloadSnapshot().ackCount).toBeGreaterThanOrEqual(1);
    await alice.sendLargeToDID(bob.identity.did, new Uint8Array(60_000).fill(3), { chunkSizeBytes: 35_000 });
    expect(receivedBytes).toHaveLength(1);
    await expect(alice.sendToName('missing.playdate', 'nope')).rejects.toThrow(/Unable to resolve/);

    // Explicit default / custom meshNode constructors
    const standalone = new PlayDateNode();
    expect(standalone.identity.did.startsWith('did:key:z')).toBe(true);
    const wrapped = new PlayDateNode({ identity: alice.identity, meshNode: alice.mesh });
    expect(wrapped.mesh).toBe(alice.mesh);

    const vc = alice.issueCredential(bob.identity.did, { role: 'peer' });
    expect(bob.verifyCredential(vc).valid).toBe(true);
    bob.revocations.revoke(createRevocationEntry(alice.identity, vc.id, 'revoked'));
    expect(bob.verifyCredential(vc).valid).toBe(false);

    const session = await alice.createForwardSecretSession(bob.identity.did);
    expect(session.remoteDID).toBe(bob.identity.did);

    // Individual store snapshot checks
    const ms = new MessageStore();
    ms.store('m1', bob.identity.did, new Uint8Array([9, 8]), { nowMs: 1000 });
    const ms2 = new MessageStore();
    expect(ms2.importState(ms.exportState(), 2000)).toBe(1);
    expect(ms2.getPendingCount()).toBe(1);

    const tm = new TrustScoreManager();
    tm.recordRelaySuccess(bob.identity.did);
    const tm2 = new TrustScoreManager();
    tm2.importState(tm.exportState());
    expect(tm2.getScore(bob.identity.did)).toBe(52);

    const topo = new TopologyManager();
    topo.processAnnouncement(new NeighborAnnouncer(alice.identity, '/a').createAnnouncement([
      { did: bob.identity.did, signalStrength: 90, latency: 5, transport: 'wifi-direct' },
    ]));
    const topo2 = new TopologyManager();
    topo2.importState(topo.exportState());
    expect(topo2.getNode(alice.identity.did)?.did).toBe(alice.identity.did);

    // Full PlayDateNode snapshot restore
    const snap = alice.exportSnapshot();
    const aliceRestored = await PlayDateNode.fromSnapshot(snap, { meshNetwork: net, namingDHT });
    expect(aliceRestored.identity.did).toBe(alice.identity.did);
    expect((await aliceRestored.auditLog.verifyChain()).valid).toBe(true);

    const badSnap = {
      ...snap,
      auditEntries: [{ ...snap.auditEntries[0], eventType: 'EVIL' }, ...snap.auditEntries.slice(1)],
    };
    await expect(PlayDateNode.fromSnapshot(badSnap)).rejects.toThrow(/Invalid audit log/);
  });
});
