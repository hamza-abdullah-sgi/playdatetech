import { mkdtemp, readFile, readdir, rm, writeFile } from 'node:fs/promises';
import net from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import {
  BroadcastChannelTransport,
  buildOnionPacket,
  createIdentity,
  createRelayReservation,
  EncryptedLocalStorage,
  FileStorageBackend,
  GossipNamingDHT,
  HopRouter,
  MAX_NAME_TTL_S,
  MemoryBroadcastBus,
  MemoryNamingDHT,
  mineDIDRegistration,
  NameRegistry,
  NameResolver,
  PADDING_BUCKETS,
  PlayDateNode,
  RelayServer,
  resolveWinningRecord,
  TcpMeshPeer,
  TopicMesh,
  TransportManager,
  TransportManagerLinkAdapter,
  VirtualMeshNetwork,
  type RelayAnnouncement,
  type RelayDHTAdapter,
} from '../src/index.js';

describe('Security Hardening & Full-Stack Wiring Verification', () => {
  const tempDirs: string[] = [];

  afterEach(async () => {
    for (const dir of tempDirs.splice(0)) {
      await rm(dir, { recursive: true, force: true });
    }
  });

  it('HopRouter hashes the entire payload and rejects post-byte-64 tampering and expired timestamps', async () => {
    const sender = createIdentity();
    const recipient = createIdentity();
    const senderRouter = new HopRouter(sender, {
      forwardEnvelope: async () => {},
      onLocalDelivery: () => {},
    });
    const recipientRouter = new HopRouter(
      recipient,
      {
        forwardEnvelope: async () => {},
        onLocalDelivery: () => {},
      },
      1000
    );

    const payload = buildOnionPacket(new TextEncoder().encode('integrity-test'), [recipient.did], sender);
    const t0 = Date.now();
    const env = senderRouter.signEnvelope({
      messageId: 'm-full-hash',
      senderId: 'onion-sealed',
      recipientId: recipient.did,
      hopPath: [recipient.did],
      ttl: 2,
      timestamp: new Date(t0).toISOString(),
      payload,
      payloadSize: payload.length,
    });

    expect(recipientRouter.validateEnvelope(env, t0)).toBe(true);

    // Tamper with a byte past index 64 (would previously bypass 64-byte slice hash)
    const tampered = new Uint8Array(env.payload);
    tampered[100] ^= 0xff;
    expect(recipientRouter.validateEnvelope({ ...env, payload: tampered }, t0)).toBe(false);

    // Timestamp older than replayWindowMs (1000ms) is rejected even after cache eviction
    expect(await recipientRouter.receiveEnvelope(env, t0)).toBe('delivered');
    expect(await recipientRouter.receiveEnvelope(env, t0 + 1500)).toBe('dropped');
  });

  it('TopicMesh enforces timestamp freshness aligned with replayWindowMs', async () => {
    const alice = createIdentity();
    const bob = createIdentity();
    const mesh = new TopicMesh(bob, undefined, 1000);
    const received: string[] = [];
    mesh.subscribe('news', (p) => received.push(new TextDecoder().decode(p)));

    const t0 = 1_700_000_000_000;
    const publisher = new TopicMesh(alice, undefined, 1000);
    const msg = await publisher.publish('news', new TextEncoder().encode('hello'), { nowMs: t0 });

    expect(await mesh.receive(msg, alice.did, t0 + 500)).toBe('accepted');
    expect(received).toEqual(['hello']);

    // Stale replay after replayWindowMs (1000ms) is dropped by timestamp check
    expect(await mesh.receive(msg, alice.did, t0 + 1500)).toBe('dropped');
    // Bad timestamp is dropped
    expect(await mesh.receive({ ...msg, messageId: 'm2', timestamp: 'not-a-date' }, alice.did, t0)).toBe('dropped');
  });

  it('TcpMeshPeer authenticates hello with challenge+Ed25519 and resists malformed JSON / unauthenticated frames', async () => {
    const alice = new TcpMeshPeer(createIdentity());
    const bob = new TcpMeshPeer(createIdentity());

    try {
      const addr = await bob.listen(0, '127.0.0.1');

      // 1. Legitimate authenticated handshake succeeds
      const remoteDid = await alice.connect(addr.host, addr.port);
      expect(remoteDid).toBe(bob.identity.did);

      // 2. Spoofed unsigned/wrong-challenge hello is rejected
      await new Promise<void>((resolve) => {
        const sock = net.createConnection({ host: addr.host, port: addr.port }, () => {
          sock.resume();
          sock.write(
            `${JSON.stringify({
              type: 'hello',
              did: alice.identity.did,
              challenge: 'wrong-challenge',
              timestamp: new Date().toISOString(),
              signature: 'bad',
            })}\n`
          );
        });
        sock.on('close', () => resolve());
        sock.on('error', () => resolve());
      });

      // 3. Malformed JSON does not crash the server
      await new Promise<void>((resolve) => {
        const sock = net.createConnection({ host: addr.host, port: addr.port }, () => {
          sock.resume();
          sock.write('{not-valid-json\n');
        });
        sock.on('close', () => resolve());
        sock.on('error', () => resolve());
      });

      // 4. Unauthenticated envelope before handshake is rejected
      await new Promise<void>((resolve) => {
        const sock = net.createConnection({ host: addr.host, port: addr.port }, () => {
          sock.resume();
          sock.write(`${JSON.stringify({ type: 'discover_req', req: {} })}\n`);
        });
        sock.on('close', () => resolve());
        sock.on('error', () => resolve());
      });

      // Verify legitimate Alice connection remains healthy after all rejected probes
      expect(bob.node.getNetworkStats().directNeighbors).toBe(1);
    } finally {
      await Promise.all([alice.close(), bob.close()]);
    }
  });

  it('Naming mitigates backdated timestamp hijacks and excessive TTLs', async () => {
    const alice = createIdentity();
    const mallory = createIdentity();
    const dht = new GossipNamingDHT();
    const registry = new NameRegistry(dht);

    const now = Date.now();
    expect((await registry.register(alice, 'safe.playdate', '/a', 3600, now)).registered).toBe(true);

    // Excessive TTL (> 1 year) is rejected
    expect((await registry.register(mallory, 'other.playdate', '/m', MAX_NAME_TTL_S + 10, now)).registered).toBe(false);

    // Mallory signs a backdated record (10 minutes in the past) trying to win oldest-timestamp tie-break
    const malloryDht = new MemoryNamingDHT();
    const malloryReg = new NameRegistry(malloryDht);
    const backdated = (await malloryReg.register(mallory, 'safe.playdate', '/evil', 3600, now - 600_000)).record!;

    // GossipNamingDHT refuses competing backdated registration against anchored owner
    expect(await dht.mergeGossipBatch([backdated], now)).toBe(0);
    expect((await new NameResolver(dht).resolve('safe.playdate', now))?.did).toBe(alice.did);

    // Records with future timestamps >5m are rejected by resolveWinningRecord
    const future = (await malloryReg.register(mallory, 'future.playdate', '/f', 3600, now + 600_000)).record!;
    expect(resolveWinningRecord([future], now)).toBeNull();
  });

  it('RelayServer expires stale reservations and enforces signed PoW-backed reservations when enabled', async () => {
    const store: RelayAnnouncement[] = [];
    const dht: RelayDHTAdapter = {
      async provide(_ns, rec) {
        store.push(rec);
      },
      async findProviders(ns) {
        return store.filter((r) => r.namespace === ns);
      },
    };
    const op = createIdentity();
    const peer1 = createIdentity();
    const peer2 = createIdentity();

    // TTL expiration frees reservation slots
    const ttlServer = new RelayServer(op.did, '/r', dht, { maxReservations: 1 }, { reservationTtlMs: 500 });
    await ttlServer.start();
    expect(ttlServer.reserve(peer1.did, 1000).accepted).toBe(true);
    expect(ttlServer.reserve(peer2.did, 1200).accepted).toBe(false);
    expect(ttlServer.reserve(peer2.did, 1600).accepted).toBe(true);
    expect(ttlServer.getActiveReservationCount(1600)).toBe(1);

    // Signed PoW-backed reservation mode rejects unsigned reserve() and validates PoW + signature
    const strictServer = new RelayServer(
      op.did,
      '/r',
      dht,
      { maxReservations: 2 },
      { requireSignedReservations: true, powDifficulty: 2, reservationTtlMs: 5000 }
    );
    await strictServer.start();
    expect(strictServer.reserve(peer1.did).accepted).toBe(false);

    const pow1 = await mineDIDRegistration(peer1, 2);
    const req1 = await createRelayReservation(peer1, op.did, pow1, 2000);
    expect((await strictServer.reserveWithProof(req1, 2000)).accepted).toBe(true);
    expect((await strictServer.reserveWithProof({ ...req1, signature: 'bad' }, 2000)).accepted).toBe(false);
  });

  it('buildOnionPacket applies uniform bucket padding automatically on the wire', () => {
    const sender = createIdentity();
    const recipient = createIdentity();
    const pktA = buildOnionPacket(new Uint8Array([1]), [recipient.did], sender);
    const pktB = buildOnionPacket(new Uint8Array(100).fill(9), [recipient.did], sender);

    expect(PADDING_BUCKETS.includes(pktA.length as (typeof PADDING_BUCKETS)[number])).toBe(true);
    expect(pktA.length).toBe(pktB.length);
  });

  it('PlayDateNode wires TrustScoreManager, LoadManager, AdaptiveRouter, PoW & TransportManagerLinkAdapter', async () => {
    // 1. Wired trust exclusion + LoadManager enforcement in MeshNode/PlayDateNode
    const net = new VirtualMeshNetwork();
    const alice = new PlayDateNode({ meshNetwork: net, requirePoW: true, powDifficulty: 2 });
    const badHop = new PlayDateNode({ meshNetwork: net, powDifficulty: 2 });
    const goodHop = new PlayDateNode({ meshNetwork: net, powDifficulty: 2 });
    const bob = new PlayDateNode({ meshNetwork: net, powDifficulty: 2 });

    // Admit PoW registrations
    for (const peer of [badHop, goodHop, bob]) {
      const reg = await peer.mineAdmissionPoW(2);
      expect(await alice.admitPeerPoW(reg)).toBe(true);
    }

    net.connect(alice.identity.did, badHop.identity.did, 5);
    net.connect(badHop.identity.did, bob.identity.did, 5);
    net.connect(alice.identity.did, goodHop.identity.did, 15);
    net.connect(goodHop.identity.did, bob.identity.did, 15);

    // Exclude badHop in Alice's TrustScoreManager -> PathDiscovery/AdaptiveRouter avoids badHop
    alice.trust.flagRoutePoisoning(badHop.identity.did);
    const received: string[] = [];
    bob.onMessage((_s, p) => received.push(new TextDecoder().decode(p)));

    const res = await alice.sendToDID(bob.identity.did, 'routed-around-untrusted');
    expect(res.status).toBe('forwarded');
    expect(res.hopPath).toEqual([goodHop.identity.did, bob.identity.did]);
    expect(received).toEqual(['routed-around-untrusted']);

    // LoadManager saturation drops forwarding on HopRouter
    goodHop.loadManager.setQueueDepth(50);
    alice.mesh.pathDiscovery.invalidatePath(bob.identity.did);
    const resWhileLoaded = await alice.sendToDID(bob.identity.did, 'dropped-at-congested-hop');
    expect(resWhileLoaded.status).toBe('forwarded');
    expect(received).toEqual(['routed-around-untrusted']); // dropped at saturated goodHop

    // 2. TransportManagerLinkAdapter runs MeshNode directly over BroadcastChannelTransport
    const bus = new MemoryBroadcastBus();
    const tmA = new TransportManager();
    const tmB = new TransportManager();
    const tmC = new TransportManager();
    const bcA = new BroadcastChannelTransport('bus-a', { bus, useNativeBroadcastChannel: false });
    const bcB = new BroadcastChannelTransport('bus-b', { bus, useNativeBroadcastChannel: false });
    const bcC = new BroadcastChannelTransport('bus-c', { bus, useNativeBroadcastChannel: false });
    tmA.registerTransport(bcA);
    tmB.registerTransport(bcB);
    tmC.registerTransport(bcC);

    const nodeA = new PlayDateNode({ transportManager: tmA, localTransportAddress: 'bus-a' });
    const nodeB = new PlayDateNode({ transportManager: tmB, localTransportAddress: 'bus-b' });
    const nodeC = new PlayDateNode({ transportManager: tmC, localTransportAddress: 'bus-c' });

    await nodeA.syncTransportPeers();
    await nodeB.syncTransportPeers();
    await nodeC.syncTransportPeers();
    await nodeA.syncTransportPeers();

    const gotViaBus: string[] = [];
    nodeC.onMessage((_s, p) => gotViaBus.push(new TextDecoder().decode(p)));
    const busSend = await nodeA.sendToDID(nodeC.identity.did, 'hello-over-transport-adapter');
    expect(busSend.status).toBe('delivered');
    expect(gotViaBus).toEqual(['hello-over-transport-adapter']);
    expect(nodeA.transportLink).toBeInstanceOf(TransportManagerLinkAdapter);

    bcA.close();
    bcB.close();
    bcC.close();
  });

  it('FileStorageBackend throws and preserves/backs up corrupt files instead of overwriting with {}', async () => {
    const dir = await mkdtemp(join(tmpdir(), 'pdt-corrupt-'));
    tempDirs.push(dir);
    const vaultPath = join(dir, 'vault.json');

    await writeFile(vaultPath, '{corrupted-json-payload', 'utf8');
    const backend = new FileStorageBackend(vaultPath);
    const storage = new EncryptedLocalStorage(backend, 2_000);

    await expect(storage.unlock('secret')).rejects.toThrow(/Corrupt storage file/);
    // Original corrupt file was preserved and backed up, never wiped to '{}'
    expect(await readFile(vaultPath, 'utf8')).toBe('{corrupted-json-payload');
    const files = await readdir(dir);
    expect(files.some((f) => f.startsWith('vault.json.corrupt.'))).toBe(true);
  });
});
