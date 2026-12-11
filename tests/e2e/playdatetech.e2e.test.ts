/**
 * PlayDateTech (@playdatetech/core) — Full End-to-End Protocol Test Suite
 *
 * Exercises the entire protocol stack working together across simulated multi-device
 * scenarios with zero servers and zero internet required:
 * 1. Sybil PoW + .playdate DHT naming + multi-hop onion-routed CRDT sync
 * 2. Concurrent multi-sender mesh routing without collisions
 * 3. Delay-tolerant store-and-forward & network partition healing
 * 4. Congestion backpressure + route-poisoning exclusion + eclipse resistance
 * 5. Voluntary gateway bridge + signed offline content cache + W3C VC + encrypted storage + audit log
 * 6. Relay Contribution Layer (desktop server + mobile client + relay failover)
 * 7. Layer 7 TransportManager priority selection wired to MeshNode multi-hop fallback
 */

import { describe, it, expect } from 'vitest';
import {
  createIdentity,
  CRDTSyncDoc,
  EncryptedLocalStorage,
  MemoryStorageBackend,
  TamperEvidentAuditLog,
  issueVerifiableCredential,
  verifyVerifiableCredential,
  initRelayContribution,
  RelayDiscovery,
  PLAYDATE_RELAY_NAMESPACE,
  VirtualMeshNetwork,
  MemoryNamingDHT,
  NameRegistry,
  NameResolver,
  TopologyManager,
  NeighborAnnouncer,
  LoadManager,
  AdaptiveRouter,
  TrustScoreManager,
  mineDIDRegistration,
  verifyDIDRegistration,
  MemoryGatewayDHT,
  GatewayManager,
  createGatewayAnnouncement,
  InternetBridge,
  verifySignedCachedContent,
  TransportManager,
  WiFiDirectTransport,
  BluetoothTransport,
  LoRaTransport,
  WebRTCTransport,
  type RelayAnnouncement,
  type RelayDHTAdapter,
  type RadioDriver,
} from '../../src/index.js';

function createRadioDriver(available: boolean, peers: string[]): RadioDriver & { payloads: Uint8Array[] } {
  const driver = {
    payloads: [] as Uint8Array[],
    isAvailable: () => available,
    send: async (data: Uint8Array) => {
      driver.payloads.push(data);
    },
    onReceive: () => {},
    discover: async () => (available ? peers : []),
  };
  return driver;
}

describe('PlayDateTech Full End-to-End Suite', () => {
  it('E2E 1: Sybil PoW -> .playdate naming -> 4-device multi-hop onion CRDT sync with zero internet', async () => {
    const namingDht = new MemoryNamingDHT();
    const registry = new NameRegistry(namingDht);
    const resolver = new NameResolver(namingDht);

    const net = new VirtualMeshNetwork();
    const alice = createIdentity();
    const bob = createIdentity();
    const carol = createIdentity();
    const dave = createIdentity();

    // Every joining device completes DID Proof-of-Work
    for (const id of [alice, bob, carol, dave]) {
      const reg = await mineDIDRegistration(id, 2);
      expect(await verifyDIDRegistration(reg, 2)).toBe(true);
    }

    // Register human-readable .playdate names on DHT
    expect((await registry.register(alice, 'alice.playdate', '/mesh/alice')).registered).toBe(true);
    expect((await registry.register(dave, 'dave.playdate', '/mesh/dave')).registered).toBe(true);

    // Linear 4-device chain: Alice <-> Bob <-> Carol <-> Dave (no direct Alice-Dave link)
    const nodeA = net.createNode(alice);
    const nodeB = net.createNode(bob);
    const nodeC = net.createNode(carol);
    const nodeD = net.createNode(dave);
    net.connect(alice.did, bob.did, 10);
    net.connect(bob.did, carol.did, 10);
    net.connect(carol.did, dave.did, 10);

    // Alice edits her local CRDT doc offline
    const docAlice = new CRDTSyncDoc(alice.did);
    docAlice.set('event', 'Saturday Park Meetup');
    docAlice.set('time', '10:00');

    // Dave prepares his CRDT doc to merge incoming updates
    const docDave = new CRDTSyncDoc(dave.did);
    docDave.set('notes', 'Bringing snacks');

    let senderSeenByDave = '';
    nodeD.onMessage((senderDID, payload) => {
      senderSeenByDave = senderDID;
      docDave.loadAndMerge(payload);
    });

    // Alice resolves "dave.playdate" without DNS and sends CRDT state over 3 hops
    const resolvedDave = await resolver.resolve('dave.playdate');
    expect(resolvedDave?.did).toBe(dave.did);

    const sendRes = await nodeA.send(docAlice.save(), resolvedDave!.did);
    expect(sendRes.status).toBe('forwarded');
    expect(sendRes.hopPath).toEqual([bob.did, carol.did, dave.did]);

    // Dave merged Alice's offline edits while preserving his own
    expect(senderSeenByDave).toBe(alice.did);
    expect(docDave.toObject()).toEqual({
      event: 'Saturday Park Meetup',
      time: '10:00',
      notes: 'Bringing snacks',
    });

    // Verify intermediate hops Bob and Carol forwarded without seeing plaintext, Alice's DID, recipient DID, or hopPath
    expect(nodeB.getNetworkStats().messagesForwarded).toBe(1);
    expect(nodeC.getNetworkStats().messagesForwarded).toBe(1);
    const seenHopIds = new Set<string>();
    for (const intercepted of net.interceptedEnvelopes) {
      expect(intercepted.envelope.senderId).toBe('onion-sealed');
      expect(intercepted.envelope.recipientId).toBe('onion-sealed');
      expect(intercepted.envelope.hopPath).toEqual([]);
      seenHopIds.add(intercepted.envelope.messageId);
      const raw = new TextDecoder().decode(intercepted.envelope.payload);
      expect(raw).not.toContain('Saturday Park Meetup');
      expect(raw).not.toContain(alice.did);
      expect(raw).not.toContain(dave.did);
    }
    expect(seenHopIds.size).toBe(net.interceptedEnvelopes.length);
  });

  it('E2E 2: Concurrent multi-sender routing across a 5-device mesh without collisions', async () => {
    const net = new VirtualMeshNetwork();
    const nodes = Array.from({ length: 5 }, () => net.createNode(createIdentity()));
    const [n0, n1, n2, n3, n4] = nodes;

    // 5-node ring + cross-link
    net.connect(n0.identity.did, n1.identity.did, 8);
    net.connect(n1.identity.did, n2.identity.did, 8);
    net.connect(n2.identity.did, n3.identity.did, 8);
    net.connect(n3.identity.did, n4.identity.did, 8);
    net.connect(n4.identity.did, n0.identity.did, 12);
    net.connect(n1.identity.did, n3.identity.did, 10);

    const inbox = new Map<string, string[]>();
    for (const n of nodes) {
      inbox.set(n.identity.did, []);
      n.onMessage((_sender, payload) => {
        inbox.get(n.identity.did)!.push(new TextDecoder().decode(payload));
      });
    }

    // Fire 6 concurrent multi-hop sends simultaneously
    await Promise.all([
      n0.send(new TextEncoder().encode('0->3-a'), n3.identity.did),
      n0.send(new TextEncoder().encode('0->3-b'), n3.identity.did),
      n4.send(new TextEncoder().encode('4->2-a'), n2.identity.did),
      n2.send(new TextEncoder().encode('2->0-a'), n0.identity.did),
      n1.send(new TextEncoder().encode('1->4-a'), n4.identity.did),
      n3.send(new TextEncoder().encode('3->0-a'), n0.identity.did),
    ]);

    expect(inbox.get(n3.identity.did)!.sort()).toEqual(['0->3-a', '0->3-b']);
    expect(inbox.get(n2.identity.did)).toEqual(['4->2-a']);
    expect(inbox.get(n0.identity.did)!.sort()).toEqual(['2->0-a', '3->0-a']);
    expect(inbox.get(n4.identity.did)).toEqual(['1->4-a']);
  });

  it('E2E 3: Store-and-forward offline queueing and automatic partition healing', async () => {
    const net = new VirtualMeshNetwork();
    const sender = net.createNode(createIdentity());
    const bridge = net.createNode(createIdentity());
    const receiver = net.createNode(createIdentity());

    net.connect(sender.identity.did, bridge.identity.did, 10);
    net.connect(bridge.identity.did, receiver.identity.did, 10);

    const received: string[] = [];
    receiver.onMessage((_s, p) => received.push(new TextDecoder().decode(p)));

    // Partition: bridge goes offline
    bridge.setOnline(false);
    const q1 = await sender.send(new TextEncoder().encode('offline-1'), receiver.identity.did);
    const q2 = await sender.send(new TextEncoder().encode('offline-2'), receiver.identity.did);
    expect(q1.status).toBe('queued');
    expect(q2.status).toBe('queued');
    expect(sender.getNetworkStats().pendingStoreCount).toBe(2);
    expect(received).toEqual([]);

    // Bridge comes back into range -> both queued messages flush cleanly
    bridge.setOnline(true);
    const deliveredIds = await sender.retryQueuedMessages();
    expect(deliveredIds.sort()).toEqual([q1.messageId, q2.messageId].sort());
    expect(sender.getNetworkStats().pendingStoreCount).toBe(0);
    expect(received.sort()).toEqual(['offline-1', 'offline-2']);
  });

  it('E2E 4: Congestion backpressure, route-poisoning exclusion, and eclipse resistance', () => {
    const src = createIdentity();
    const hopCongested = createIdentity();
    const hopPoisoned = createIdentity();
    const hopHealthy = createIdentity();
    const dst = createIdentity();

    const topo = new TopologyManager();
    const trust = new TrustScoreManager();
    const router = new AdaptiveRouter(topo, trust);

    topo.processAnnouncement(
      new NeighborAnnouncer(src, '/src').createAnnouncement([
        { did: hopCongested.did, signalStrength: 95, latency: 5, transport: 'wifi-direct' },
        { did: hopPoisoned.did, signalStrength: 95, latency: 5, transport: 'wifi-direct' },
        { did: hopHealthy.did, signalStrength: 85, latency: 12, transport: 'wifi-direct' },
      ])
    );
    for (const h of [hopCongested, hopPoisoned, hopHealthy]) {
      topo.processAnnouncement(
        new NeighborAnnouncer(h, '/hop').createAnnouncement([
          { did: dst.did, signalStrength: 90, latency: 10, transport: 'wifi-direct' },
        ])
      );
    }

    // Verify eclipse resistance (>= 3 node-disjoint paths)
    expect(router.hasEclipseResistance(src.did, dst.did, 3)).toBe(true);

    // Congestion on hopCongested (>=80%) + route poisoning on hopPoisoned
    const loadMgr = new LoadManager(hopCongested, { maxQueueDepth: 10 });
    loadMgr.setQueueDepth(9);
    router.handleBackpressure(loadMgr.createBackpressureSignal());
    trust.flagRoutePoisoning(hopPoisoned.did);

    // Adaptive router selects hopHealthy
    expect(router.selectOptimalPath(src.did, dst.did)).toEqual([hopHealthy.did, dst.did]);
  });

  it('E2E 5: Gateway signed offline cache + W3C VC + AES-256-GCM storage + tamper-evident audit log', async () => {
    const institution = createIdentity();
    const citizen = createIdentity();
    const gatewayNode = createIdentity();

    // 1. Gateway announces capability and caches signed internet content
    const gwDht = new MemoryGatewayDHT();
    await gwDht.announceGateway(
      createGatewayAnnouncement(
        gatewayNode,
        { internetBridge: true, dnsResolver: true, contentCache: true },
        1500
      )
    );
    const gm = new GatewayManager(gwDht);
    const bestGw = await gm.selectBestGateway('contentCache');
    expect(bestGw?.deviceDID).toBe(gatewayNode.did);

    const bridge = new InternetBridge(gatewayNode, {
      forward: async (_url, payload) => payload,
    });
    const signedCache = bridge.cacheContent(
      'https://trust.example/revocation-list.json',
      new TextEncoder().encode('{"revoked":[]}'),
      'application/json'
    );
    expect(verifySignedCachedContent(signedCache)).toBe(true);

    // 2. Institution issues an offline W3C Verifiable Credential to citizen
    const vc = issueVerifiableCredential({
      issuer: institution,
      subjectDID: citizen.did,
      types: ['DigitalIdentityCredential'],
      claims: { verifiedResident: true },
      expiresInMs: 3_600_000,
    });
    expect(verifyVerifiableCredential(vc).valid).toBe(true);

    // 3. Citizen stores credential encrypted at rest & logs audit trail
    const backend = new MemoryStorageBackend();
    const storage = new EncryptedLocalStorage(backend, 10_000);
    await storage.unlock(citizen.edSecretKey);
    await storage.set('vc:resident', vc);
    expect(backend.getItem('vc:resident')).not.toContain('verifiedResident');
    expect(await storage.get('vc:resident')).toEqual(vc);

    const audit = new TamperEvidentAuditLog();
    await audit.append(citizen, 'CREDENTIAL_RECEIVED', { issuer: institution.did, vcId: vc.id });
    await audit.append(citizen, 'GATEWAY_CACHE_VERIFIED', { gateway: gatewayNode.did });
    expect((await audit.verifyChain()).valid).toBe(true);
  });

  it('E2E 6: Relay Contribution Layer — desktop relay server, mobile client, and failover', async () => {
    const store: RelayAnnouncement[] = [];
    const dht: RelayDHTAdapter = {
      async provide(_ns, record) {
        store.push(record);
      },
      async findProviders(ns) {
        return store.filter((r) => r.namespace === ns);
      },
    };

    const desktop1 = createIdentity();
    const desktop2 = createIdentity();
    const mobile = createIdentity();

    const d1 = await initRelayContribution(desktop1.did, {
      multiaddr: '/ip4/198.51.100.1/tcp/4001/p2p/Desktop1',
      dht,
      capabilityEnv: {
        getBattery: async () => ({ charging: true }),
        checkPublicReachability: async () => true,
        getStorageItem: () => null,
      },
    });
    const d2 = await initRelayContribution(desktop2.did, {
      multiaddr: '/ip4/198.51.100.2/tcp/4001/p2p/Desktop2',
      dht,
      capabilityEnv: {
        getBattery: async () => ({ charging: true }),
        checkPublicReachability: async () => true,
        getStorageItem: () => null,
      },
    });
    expect(d1.mode).toBe('server');
    expect(d2.mode).toBe('server');

    const mRes = await initRelayContribution(mobile.did, {
      multiaddr: '/ip4/10.0.0.5/tcp/4001/p2p/Mobile',
      dht,
      capabilityEnv: {
        getBattery: async () => ({ charging: false }),
        checkPublicReachability: async () => false,
        getStorageItem: () => null,
      },
    });
    expect(mRes.mode).toBe('client');
    expect(mRes.connectedRelays.map((r) => r.namespace)).toEqual([
      PLAYDATE_RELAY_NAMESPACE,
      PLAYDATE_RELAY_NAMESPACE,
    ]);

    // Simulate desktop1 going offline/blacklisted -> discovery fails over to desktop2
    const discovery = new RelayDiscovery(dht);
    discovery.blacklistRelayDID(desktop1.did);
    const remaining = await discovery.discoverRelays();
    expect(remaining.map((r) => r.operatorDID)).toEqual([desktop2.did]);
  });

  it('E2E 7: Layer 7 TransportManager falls back seamlessly into multi-hop MeshNode delivery', async () => {
    const net = new VirtualMeshNetwork();
    const A = net.createNode(createIdentity());
    const B = net.createNode(createIdentity());
    const C = net.createNode(createIdentity());
    net.connect(A.identity.did, B.identity.did, 10);
    net.connect(B.identity.did, C.identity.did, 10);

    const receivedByC: string[] = [];
    C.onMessage((_s, p) => receivedByC.push(new TextDecoder().decode(p)));

    // Local radio drivers only see B directly (not C)
    const wifiDriver = createRadioDriver(true, [B.identity.did]);
    const btDriver = createRadioDriver(true, [B.identity.did]);
    const webrtcDriver = createRadioDriver(false, []); // offline / no internet
    const loraDriver = createRadioDriver(false, []);

    const tm = new TransportManager();
    tm.registerTransport(new WiFiDirectTransport(wifiDriver));
    tm.registerTransport(new BluetoothTransport(btDriver));
    tm.registerTransport(new WebRTCTransport(webrtcDriver));
    tm.registerTransport(new LoRaTransport(loraDriver));

    // Direct small message to B uses Bluetooth
    const resB = await tm.send(new TextEncoder().encode('hi-B'), B.identity.did);
    expect(resB.transport).toBe('bluetooth');
    expect(btDriver.payloads).toHaveLength(1);

    // Out-of-range message to C falls back to multi-hop MeshNode (A -> B -> C)
    const resC = await tm.send(
      new TextEncoder().encode('hi-C-via-mesh'),
      C.identity.did,
      async (data, recipient) => {
        await A.send(data, recipient);
      }
    );
    expect(resC.transport).toBe('multi-hop');
    expect(receivedByC).toEqual(['hi-C-via-mesh']);
  });
});
