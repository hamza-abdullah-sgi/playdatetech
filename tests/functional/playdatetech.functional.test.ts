/**
 * PlayDateTech (@playdatetech/core) — Black-Box Functional Test Suite
 *
 * Imports exclusively from the built distribution (`../../dist/index.js`) to
 * verify the complete packaged protocol SDK end-to-end across real-world
 * application domains (Identity/eIDAS 2.0, Healthcare CRDT, Disaster-Zone Mesh,
 * Community Relay Lifecycle, and Dynamic Radio Transport Switching).
 */

import { describe, it, expect } from 'vitest';
import {
  createIdentity,
  exportIdentity,
  importIdentity,
  createKeyRotationProof,
  verifyKeyRotationProof,
  encryptTextForDID,
  decryptTextFromDID,
  CRDTSyncDoc,
  EncryptedLocalStorage,
  MemoryStorageBackend,
  TamperEvidentAuditLog,
  issueVerifiableCredential,
  verifyVerifiableCredential,
  initRelayContribution,
  RelayDiscovery,
  BootstrapRelayManager,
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
  createGroupCharter,
  rotateGroupCharter,
  encryptGroupMessage,
  decryptGroupMessage,
  issueSelectiveCredential,
  deriveDisclosedCredential,
  verifyDisclosedCredential,
  RevocationRegistry,
  createRevocationEntry,
  PlayDateNode,
  BroadcastChannelTransport,
  MemoryBroadcastBus,
  FetchInternetForwarder,
  type RelayAnnouncement,
  type RelayDHTAdapter,
  type RadioDriver,
} from '../../dist/index.js';
import { runCli } from '../../dist/cli.js';

function makeRadioDriver(available: boolean, peers: string[]): RadioDriver & { log: Uint8Array[] } {
  const log: Uint8Array[] = [];
  return {
    log,
    isAvailable: () => available,
    send: async (data) => {
      log.push(data);
    },
    onReceive: () => {},
    discover: async () => (available ? peers : []),
  };
}

describe('PlayDateTech Complete Application Functional Tests (against dist/index.js)', () => {
  it('FUNC-01: Citizen digital identity lifecycle — creation, backup, key rotation, VC, encrypted custody, and audit log', async () => {
    const audit = new TamperEvidentAuditLog();
    const backend = new MemoryStorageBackend();
    const vault = new EncryptedLocalStorage(backend, 5_000);

    // 1. Citizen generates identity on-device
    const originalId = createIdentity();
    await audit.append(originalId, 'IDENTITY_CREATED', { did: originalId.did });

    // 2. Backup & restore identity
    const exported = exportIdentity(originalId);
    const restored = importIdentity(exported);
    expect(restored.did).toBe(originalId.did);

    // 3. Store in encrypted vault at rest
    await vault.unlock(originalId.edSecretKey);
    await vault.set('identity-backup', exported);
    expect(backend.getItem('identity-backup')).not.toContain(exported.edSecretKey);

    // 4. Key rotation flow (compromised old device -> new keypair)
    const rotatedId = createIdentity();
    const rotationProof = createKeyRotationProof(originalId, rotatedId);
    expect(verifyKeyRotationProof(rotationProof)).toBe(true);
    await audit.append(rotatedId, 'KEY_ROTATED', { previousDID: originalId.did });

    // 5. Government / issuer issues an eIDAS 2.0-aligned Verifiable Credential to rotated DID
    const authority = createIdentity();
    const vc = issueVerifiableCredential({
      issuer: authority,
      subjectDID: rotatedId.did,
      types: ['EUDigitalIdentityCredential'],
      claims: { residencyStatus: 'verified', ageOver18: true },
      expiresInMs: 86_400_000,
    });
    expect(verifyVerifiableCredential(vc).valid).toBe(true);
    await vault.set('vc:id', vc);

    // 6. Lock vault, re-unlock, confirm VC & audit log integrity
    vault.lock();
    expect(vault.isUnlocked()).toBe(false);
    await vault.unlock(originalId.edSecretKey);
    expect(await vault.get('vc:id')).toEqual(vc);
    expect((await audit.verifyChain()).valid).toBe(true);
  });

  it('FUNC-02: Healthcare decentralized clinical trial — offline E2E consent + multi-site CRDT sync', async () => {
    const patient = createIdentity();
    const clinicA = createIdentity();
    const clinicB = createIdentity();
    const eavesdropper = createIdentity();

    // Patient signs consent Verifiable Credential
    const consentVC = issueVerifiableCredential({
      issuer: patient,
      subjectDID: clinicA.did,
      types: ['ClinicalTrialConsentCredential'],
      claims: { trialCode: 'ONCO-2026', consentGranted: true },
    });
    expect(verifyVerifiableCredential(consentVC).valid).toBe(true);

    // Patient sends encrypted symptoms note to Clinic A
    const encryptedNote = encryptTextForDID(
      'Day 4: mild fatigue, temp 36.8C',
      clinicA.did,
      patient.boxSecretKey
    );
    expect(decryptTextFromDID(encryptedNote, patient.did, eavesdropper.boxSecretKey)).toBeNull();
    expect(decryptTextFromDID(encryptedNote, patient.did, clinicA.boxSecretKey)).toBe(
      'Day 4: mild fatigue, temp 36.8C'
    );

    // Two offline clinics update patient chart concurrently and sync via CRDT
    const chartA = new CRDTSyncDoc(clinicA.did);
    const chartB = new CRDTSyncDoc(clinicB.did);
    chartA.set('vitals', 'BP 118/76');
    chartB.set('medication', 'Dose 2 administered');

    chartA.loadAndMerge(chartB.save());
    chartB.loadAndMerge(chartA.save());
    expect(chartA.toObject()).toEqual({
      vitals: 'BP 118/76',
      medication: 'Dose 2 administered',
    });
    expect(chartB.toObject()).toEqual(chartA.toObject());
  });

  it('FUNC-03: Disaster-zone zero-internet rescue — PoW admission, .playdate naming, multi-hop onion routing & partition healing', async () => {
    const namingDht = new MemoryNamingDHT();
    const registry = new NameRegistry(namingDht);
    const resolver = new NameResolver(namingDht);

    const net = new VirtualMeshNetwork();
    const responder = createIdentity();
    const drone = createIdentity();
    const camp = createIdentity();
    const hospital = createIdentity();

    // All rescue nodes pass Sybil PoW check
    for (const id of [responder, drone, camp, hospital]) {
      const pow = await mineDIDRegistration(id, 2);
      expect(await verifyDIDRegistration(pow, 2)).toBe(true);
    }

    await registry.register(hospital, 'hospital.playdate', '/mesh/hospital');
    const resolvedHospital = await resolver.resolve('hospital.playdate');
    expect(resolvedHospital?.did).toBe(hospital.did);

    const nResp = net.createNode(responder);
    const nDrone = net.createNode(drone);
    const nCamp = net.createNode(camp);
    const nHosp = net.createNode(hospital);

    // Responder <-> Drone <-> Camp <-> Hospital
    net.connect(responder.did, drone.did, 12);
    net.connect(drone.did, camp.did, 15);
    net.connect(camp.did, hospital.did, 10);

    const hospitalAlerts: string[] = [];
    nHosp.onMessage((sender, payload) => {
      if (sender === responder.did) {
        hospitalAlerts.push(new TextDecoder().decode(payload));
      }
    });

    // Drone temporarily loses power -> alert queues safely in responder's store-and-forward queue
    nDrone.setOnline(false);
    const queued = await nResp.send(
      new TextEncoder().encode('SOS: 3 injured at Grid 4B'),
      resolvedHospital!.did
    );
    expect(queued.status).toBe('queued');

    // Drone regains connectivity -> queued alert flushes across 3 hops to hospital
    nDrone.setOnline(true);
    const delivered = await nResp.retryQueuedMessages();
    expect(delivered).toEqual([queued.messageId]);
    expect(hospitalAlerts).toEqual(['SOS: 3 injured at Grid 4B']);
    expect(nCamp.getNetworkStats().messagesForwarded).toBe(1);

    // Verify no relay hop could inspect plaintext or responder DID
    for (const frame of net.interceptedEnvelopes) {
      expect(frame.envelope.senderId).toBe('onion-sealed');
      const raw = new TextDecoder().decode(frame.envelope.payload);
      expect(raw).not.toContain('SOS: 3 injured');
      expect(raw).not.toContain(responder.did);
    }
  });

  it('FUNC-04: Community relay lifecycle — cold-start bootstrap, desktop contribution, congestion & poisoning reroute', async () => {
    // 1. Bootstrap relay connects on cold start with failover
    const bootstrap = new BootstrapRelayManager({
      relays: BootstrapRelayManager.parseRelayEnv('/ip4/1.1.1.1/tcp/4001/p2p/B1,/ip4/2.2.2.2/tcp/4001/p2p/B2'),
      dial: async (addr) => {
        if (addr.includes('B1')) throw new Error('unreachable');
      },
    });
    expect(await bootstrap.connect()).toEqual({
      connected: true,
      relay: '/ip4/2.2.2.2/tcp/4001/p2p/B2',
    });

    // 2. Desktop nodes join and contribute relays; mobile discovers them
    const store: RelayAnnouncement[] = [];
    const relayDht: RelayDHTAdapter = {
      async provide(_ns, rec) {
        store.push(rec);
      },
      async findProviders(ns) {
        return store.filter((r) => r.namespace === ns);
      },
    };
    const desktopA = createIdentity();
    const desktopB = createIdentity();
    const mobile = createIdentity();

    await initRelayContribution(desktopA.did, {
      multiaddr: '/ip4/203.0.113.1/tcp/4001/p2p/DA',
      dht: relayDht,
      capabilityEnv: { getBattery: async () => ({ charging: true }), checkPublicReachability: async () => true, getStorageItem: () => null },
    });
    await initRelayContribution(desktopB.did, {
      multiaddr: '/ip4/203.0.113.2/tcp/4001/p2p/DB',
      dht: relayDht,
      capabilityEnv: { getBattery: async () => ({ charging: true }), checkPublicReachability: async () => true, getStorageItem: () => null },
    });

    const mobileRes = await initRelayContribution(mobile.did, {
      multiaddr: '/mobile',
      dht: relayDht,
      capabilityEnv: { getBattery: async () => ({ charging: false }), checkPublicReachability: async () => false, getStorageItem: () => null },
    });
    expect(mobileRes.mode).toBe('client');
    expect(mobileRes.connectedRelays).toHaveLength(2);

    // 3. Topology + congestion + trust rerouting around overloaded or malicious relay
    const topo = new TopologyManager();
    const trust = new TrustScoreManager();
    const router = new AdaptiveRouter(topo, trust);
    const dst = createIdentity();

    topo.processAnnouncement(
      new NeighborAnnouncer(mobile, '/mobile').createAnnouncement([
        { did: desktopA.did, signalStrength: 95, latency: 10, transport: 'webrtc' },
        { did: desktopB.did, signalStrength: 90, latency: 15, transport: 'webrtc' },
      ])
    );
    topo.processAnnouncement(
      new NeighborAnnouncer(desktopA, '/da').createAnnouncement([
        { did: dst.did, signalStrength: 90, latency: 10, transport: 'webrtc' },
      ])
    );
    topo.processAnnouncement(
      new NeighborAnnouncer(desktopB, '/db').createAnnouncement([
        { did: dst.did, signalStrength: 90, latency: 10, transport: 'webrtc' },
      ])
    );

    const loadA = new LoadManager(desktopA, { maxQueueDepth: 10 });
    loadA.setQueueDepth(9);
    router.handleBackpressure(loadA.createBackpressureSignal());
    expect(router.selectOptimalPath(mobile.did, dst.did)).toEqual([desktopB.did, dst.did]);

    // Also verify RelayDiscovery blacklisting removes compromised relay
    const discovery = new RelayDiscovery(relayDht);
    discovery.blacklistRelayDID(desktopA.did);
    expect((await discovery.discoverRelays()).map((r) => r.operatorDID)).toEqual([desktopB.did]);
  });

  it('FUNC-05: Dynamic radio switching + gateway signed cache under changing conditions', async () => {
    const gatewayId = createIdentity();
    const gwDht = new MemoryGatewayDHT();
    await gwDht.announceGateway(
      createGatewayAnnouncement(gatewayId, { internetBridge: true, dnsResolver: true, contentCache: true }, 1200)
    );
    const gm = new GatewayManager(gwDht);
    expect((await gm.selectBestGateway('internetBridge'))?.deviceDID).toBe(gatewayId.did);

    const bridge = new InternetBridge(gatewayId, { forward: async (_u, p) => p });
    const cachedGuide = bridge.cacheContent(
      'https://aid.example/first-aid.txt',
      new TextEncoder().encode('First Aid Guide v1'),
      'text/plain'
    );
    expect(verifySignedCachedContent(cachedGuide)).toBe(true);
    expect(new TextDecoder().decode(bridge.getCachedContent('https://aid.example/first-aid.txt')!.body)).toBe(
      'First Aid Guide v1'
    );

    // Dynamic physical radio selection: large -> WiFi Direct, small -> Bluetooth, remote -> LoRa, unreachable -> Multi-hop
    const wifiDriver = makeRadioDriver(true, ['peer-nearby']);
    const btDriver = makeRadioDriver(true, ['peer-nearby']);
    const rtcDriver = makeRadioDriver(false, []); // internet down
    const loraDriver = makeRadioDriver(true, ['peer-valley']);

    const tm = new TransportManager();
    tm.registerTransport(new WiFiDirectTransport(wifiDriver));
    tm.registerTransport(new BluetoothTransport(btDriver));
    tm.registerTransport(new WebRTCTransport(rtcDriver));
    tm.registerTransport(new LoRaTransport(loraDriver));

    expect((await tm.send(new Uint8Array(16_384), 'peer-nearby')).transport).toBe('wifi-direct');
    expect((await tm.send(new Uint8Array(256), 'peer-nearby')).transport).toBe('bluetooth');
    expect((await tm.send(new Uint8Array(128), 'peer-valley')).transport).toBe('lora');

    const net = new VirtualMeshNetwork();
    const n1 = net.createNode(createIdentity());
    const n2 = net.createNode(createIdentity());
    const n3 = net.createNode(createIdentity());
    net.connect(n1.identity.did, n2.identity.did, 10);
    net.connect(n2.identity.did, n3.identity.did, 10);

    const got: string[] = [];
    n3.onMessage((_s, p) => got.push(new TextDecoder().decode(p)));
    const fallbackRes = await tm.send(
      new TextEncoder().encode('over-the-horizon'),
      n3.identity.did,
      async (data, dest) => {
        await n1.send(data, dest);
      }
    );
    expect(fallbackRes.transport).toBe('multi-hop');
    expect(got).toEqual(['over-the-horizon']);
  });

  it('FUNC-06: v1.1.0 built dist/index.js end-to-end — ratchet, groups, selective VC + revocation, PlayDateNode, chunking & bus', async () => {
    const net = new VirtualMeshNetwork();
    const namingDHT = new MemoryNamingDHT();
    const alice = new PlayDateNode({ meshNetwork: net, namingDHT });
    const bob = new PlayDateNode({ meshNetwork: net, namingDHT });
    const carol = new PlayDateNode({ meshNetwork: net, namingDHT });
    net.connect(alice.identity.did, bob.identity.did, 10);
    net.connect(bob.identity.did, carol.identity.did, 10);

    // 1. PlayDateNode naming + large chunked transfer + signed ACK across dist/index.js
    await alice.unlockVault();
    await carol.registerName('carol-v11.playdate');
    const acks: string[] = [];
    const carolPayloads: Uint8Array[] = [];
    alice.onAck((ack) => acks.push(ack.messageId));
    carol.onMessage((_from, payload) => carolPayloads.push(payload));

    const large = new Uint8Array(75_000).fill(9);
    await alice.sendLargeToDID(carol.identity.did, large, { chunkSizeBytes: 40_000 });
    expect(carolPayloads).toEqual([large]);
    expect(acks).toHaveLength(2);

    // 2. Forward-secret ratchet + Group epoch rotation
    const rA = await alice.createForwardSecretSession(carol.identity.did);
    const rC = await carol.createForwardSecretSession(alice.identity.did);
    const enc = await rA.encrypt(new TextEncoder().encode('dist-ratchet'));
    expect(new TextDecoder().decode((await rC.decrypt(enc))!)).toBe('dist-ratchet');

    const { charter, groupKey } = createGroupCharter(alice.identity, 'ops', [bob.identity.did, carol.identity.did]);
    const g2 = rotateGroupCharter(charter, alice.identity, [bob.identity.did]);
    const g2Msg = encryptGroupMessage(g2.charter, g2.groupKey, alice.identity, new TextEncoder().encode('bob-only'));
    expect(decryptGroupMessage(g2Msg, groupKey)).toBeNull();
    expect(new TextDecoder().decode(decryptGroupMessage(g2Msg, g2.groupKey, g2.charter)!)).toBe('bob-only');

    // 3. Selective VC disclosure & revocation
    const sdvc = await issueSelectiveCredential({
      issuer: alice.identity,
      subjectDID: bob.identity.did,
      claims: { role: 'lead', clearance: 'top-secret' },
    });
    const disclosed = deriveDisclosedCredential(sdvc, ['role']);
    const rev = new RevocationRegistry();
    expect((await verifyDisclosedCredential(disclosed, Date.now(), rev)).claims).toEqual({ role: 'lead' });
    rev.revoke(createRevocationEntry(alice.identity, sdvc.rootVC.id, 'expired-role'));
    expect((await verifyDisclosedCredential(disclosed, Date.now(), rev)).reason).toBe('Credential revoked');

    // 4. Snapshot restore + BroadcastChannelTransport + FetchInternetForwarder
    const restored = await PlayDateNode.fromSnapshot(alice.exportSnapshot(), { meshNetwork: net, namingDHT });
    expect(restored.identity.did).toBe(alice.identity.did);

    const bus = new MemoryBroadcastBus();
    const b1 = new BroadcastChannelTransport('b1', { bus, useNativeBroadcastChannel: false });
    const b2 = new BroadcastChannelTransport('b2', { bus, useNativeBroadcastChannel: false });
    expect(await b1.discover()).toContain('b2');
    b1.close();
    b2.close();

    const ff = new FetchInternetForwarder({
      allowedOrigins: ['https://bridge.local'],
      fetchImpl: async () => new Response('bridged', { status: 200 }),
    });
    expect(new TextDecoder().decode(await ff.forward('https://bridge.local/api', new Uint8Array()))).toBe('bridged');
  });

  it('FUNC-07: CLI (runCli) supports identity creation, PoW mining, VC issue/verify & error handling', async () => {
    const out: string[] = [];
    const err: string[] = [];
    const io = {
      stdout: (s: string) => out.push(s),
      stderr: (s: string) => err.push(s),
    };

    expect(await runCli(['--help'], io)).toBe(0);
    expect(out.at(-1)).toContain('PlayDateTech CLI');

    expect(await runCli(['identity', 'create'], io)).toBe(0);
    const idJson = out.at(-1)!;
    const issuerObj = JSON.parse(idJson);
    expect(issuerObj.did.startsWith('did:key:z')).toBe(true);

    expect(await runCli(['pow', 'mine', '1'], io)).toBe(0);
    expect(JSON.parse(out.at(-1)!).hash.startsWith('0')).toBe(true);
    expect(await runCli(['pow', 'mine', '99'], io)).toBe(1);

    const subject = createIdentity();
    expect(await runCli(['vc', 'issue', idJson, subject.did, '{"role":"member"}'], io)).toBe(0);
    const vcJson = out.at(-1)!;
    expect(await runCli(['vc', 'verify', vcJson], io)).toBe(0);
    expect(JSON.parse(out.at(-1)!).valid).toBe(true);

    expect(await runCli(['vc', 'verify', '{}'], io)).toBe(1);
    expect(await runCli(['vc', 'issue'], io)).toBe(1);
    expect(await runCli(['vc', 'verify'], io)).toBe(1);
    expect(await runCli(['unknown', 'cmd'], io)).toBe(1);
    expect(err.length).toBeGreaterThanOrEqual(4);
  });
});
