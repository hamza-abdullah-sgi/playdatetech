import { describe, it, expect, vi } from 'vitest';
import { createIdentity } from '../../src/primitives/identity.js';
import {
  MemoryNamingDHT,
  NameRegistry,
  hashNameLabel,
  normalizePlayDateLabel,
  isNameRecordExpired,
  verifyNameRecordSignature,
  resolveWinningRecord,
} from '../../src/mesh/naming/nameRegistry.js';
import { NameResolver } from '../../src/mesh/naming/nameResolver.js';
import { TopologyManager } from '../../src/mesh/topology/topologyManager.js';
import { NeighborAnnouncer } from '../../src/mesh/topology/neighborAnnouncer.js';
import { LoadManager } from '../../src/mesh/congestion/loadManager.js';
import { AdaptiveRouter } from '../../src/mesh/congestion/adaptiveRouter.js';
import { TrustScoreManager } from '../../src/mesh/security/trustScoreManager.js';
import { mineDIDRegistration, verifyDIDRegistration } from '../../src/mesh/security/sybilDefense.js';
import {
  MemoryGatewayDHT,
  GatewayManager,
  createGatewayAnnouncement,
  verifyGatewayAnnouncement,
} from '../../src/mesh/gateway/gatewayManager.js';
import { InternetBridge, verifySignedCachedContent } from '../../src/mesh/gateway/internetBridge.js';
import { TransportManager } from '../../src/mesh/transport/transportManager.js';
import { WiFiDirectTransport, type RadioDriver } from '../../src/mesh/transport/wifiDirectTransport.js';
import { BluetoothTransport } from '../../src/mesh/transport/bluetoothTransport.js';
import { LoRaTransport } from '../../src/mesh/transport/loraTransport.js';
import { WebRTCTransport } from '../../src/mesh/transport/webrtcTransport.js';

function createMockRadioDriver(available: boolean, peers: string[]): RadioDriver & { sent: number } {
  const driver = {
    sent: 0,
    isAvailable: () => available,
    send: async () => {
      driver.sent += 1;
    },
    onReceive: () => {},
    discover: async () => (available ? peers : []),
  };
  return driver;
}

describe('Full Mesh Layers 2–7 — Every Function & Method', () => {
  describe('Layer 2: Naming (nameRegistry.ts & nameResolver.ts)', () => {
    it('normalizePlayDateLabel & hashNameLabel normalize case and whitespace deterministically', async () => {
      expect(normalizePlayDateLabel(' Sarah ')).toBe('sarah.playdate');
      expect(normalizePlayDateLabel('SARAH.PLAYDATE')).toBe('sarah.playdate');
      expect(await hashNameLabel('sarah')).toBe(await hashNameLabel('SARAH.playdate'));
    });

    it('isNameRecordExpired & verifyNameRecordSignature validate TTL, bad timestamps, and null records', async () => {
      const id = createIdentity();
      const dht = new MemoryNamingDHT();
      const reg = new NameRegistry(dht);
      const rec = (await reg.register(id, 'alice', '/m', 60, 1000)).record!;

      expect(isNameRecordExpired(rec, 1000 + 30_000)).toBe(false);
      expect(isNameRecordExpired(rec, 1000 + 60_000)).toBe(true);
      expect(isNameRecordExpired({ ...rec, timestamp: 'bad' }, 1000)).toBe(true);

      expect(verifyNameRecordSignature(rec)).toBe(true);
      expect(verifyNameRecordSignature(null as any)).toBe(false);
      expect(verifyNameRecordSignature({ ...rec, signature: 'bad' })).toBe(false);
    });

    it('resolveWinningRecord handles empty, renewals, and tie-breaking across partitions', async () => {
      expect(resolveWinningRecord([])).toBeNull();

      const idA = createIdentity();
      const idB = createIdentity();
      const regA = new NameRegistry(new MemoryNamingDHT());
      const regB = new NameRegistry(new MemoryNamingDHT());

      const rA1 = (await regA.register(idA, 'park', '/a1', 3600, 5000)).record!;
      const rA2 = (await regA.register(idA, 'park', '/a2', 3600, 6000)).record!;
      const rB = (await regB.register(idB, 'park', '/b1', 3600, 5000)).record!;

      // Same DID renewal chooses latest timestamp; across DIDs, smaller DID wins tie at 5000
      const winner = resolveWinningRecord([rA1, rA2, rB], 6100)!;
      if (idA.did <= idB.did) {
        expect(winner.did).toBe(idA.did);
        expect(winner.address).toBe('/a2');
      } else {
        expect(winner.did).toBe(idB.did);
      }
    });

    it('NameRegistry & NameResolver handle anti-squatting, caching, clearCache, and DHT errors', async () => {
      const dht = new MemoryNamingDHT();
      const reg = new NameRegistry(dht);
      const resolver = new NameResolver(dht);
      const owner = createIdentity();
      const squatter = createIdentity();

      expect((await reg.register(owner, 'home', '/h1', 3600, 1000)).registered).toBe(true);
      expect((await reg.register(squatter, 'home', '/h2', 3600, 1500)).registered).toBe(false);

      expect(resolver.isPlayDateName('home.playdate')).toBe(true);
      expect(resolver.isPlayDateName('example.com')).toBe(false);
      expect((await resolver.resolve('home.playdate', 2000))?.did).toBe(owner.did);
      expect((await resolver.resolve('home.playdate', 2100))?.did).toBe(owner.did); // cache hit
      resolver.clearCache();
      expect(await resolver.resolve('home.playdate', 1000 + 4_000_000)).toBeNull(); // expired

      const failingResolver = new NameResolver({
        put: async () => {},
        get: async () => {
          throw new Error('fail');
        },
      });
      expect(await failingResolver.resolve('home.playdate')).toBeNull();
    });
  });

  describe('Layer 3: Topology (TopologyManager & NeighborAnnouncer)', () => {
    it('createAnnouncement, processAnnouncement, recordDirectObservation, pruneStaleNodes, findAllPaths & getters', () => {
      const A = createIdentity();
      const B = createIdentity();
      const C = createIdentity();

      const announcer = new NeighborAnnouncer(A, '/a');
      const validAnn = announcer.createAnnouncement(
        [{ did: B.did, signalStrength: 90, latency: 10, transport: 'wifi-direct' }],
        20,
        1000
      );

      const topo = new TopologyManager();
      expect(topo.processAnnouncement({ ...validAnn, signature: 'bad' }, 1000)).toBe(false);
      expect(topo.processAnnouncement(validAnn, 1000)).toBe(true);
      expect(topo.getNode(A.did)?.loadLevel).toBe(20);
      expect(topo.getEdges(A.did)).toHaveLength(1);
      expect(topo.getEdges('missing')).toEqual([]);
      expect(topo.getSnapshot().nodes.size).toBe(2);

      // Direct observation overwrites existing edge cleanly
      topo.recordDirectObservation(
        B.did,
        C.did,
        { signalStrength: 80, latency: 15, transport: 'bluetooth' },
        1000
      );
      topo.recordDirectObservation(
        B.did,
        C.did,
        { signalStrength: 95, latency: 5, transport: 'wifi-direct' },
        1000
      );
      expect(topo.getEdges(B.did)).toHaveLength(1);
      expect(topo.findAllPaths(A.did, C.did, 7)).toEqual([[B.did, C.did]]);

      // Pruning marks unreachable at 10m and skips unreachable edges in findAllPaths
      const stale = topo.pruneStaleNodes(1000 + 15 * 60 * 1000);
      expect(stale.markedUnreachable).toContain(B.did);
      expect(topo.findAllPaths(A.did, C.did, 7)).toEqual([]);

      // Pruning evicts at 60m
      const evicted = topo.pruneStaleNodes(1000 + 65 * 60 * 1000);
      expect(evicted.removed.length).toBeGreaterThan(0);
    });
  });

  describe('Layer 4: Congestion Control (LoadManager & AdaptiveRouter)', () => {
    it('LoadManager: canForward, recordForward, setQueueDepth, getCurrentLoad, shouldSignalBackpressure, create/verify, getLimits', () => {
      const id = createIdentity();
      const lm = new LoadManager(id, {
        maxQueueDepth: 10,
        maxForwardPerSecond: 2,
        maxForwardBandwidth: 1000,
      });

      expect(lm.canForward(500, 1000).allowed).toBe(true);
      lm.recordForward(500, 1000);
      lm.recordForward(400, 1000);
      expect(lm.canForward(50, 1000).reason).toMatch(/rate limit/i);

      const bwLm = new LoadManager(id, { maxForwardPerSecond: 10, maxForwardBandwidth: 500 });
      bwLm.recordForward(400, 1000);
      expect(bwLm.canForward(200, 1000).reason).toMatch(/bandwidth limit/i);

      lm.setQueueDepth(8);
      expect(lm.getCurrentLoad(2500)).toBe(80);
      expect(lm.shouldSignalBackpressure(2500)).toBe(true);
      const sig = lm.createBackpressureSignal(2500);
      expect(LoadManager.verifyBackpressureSignal(sig)).toBe(true);
      expect(LoadManager.verifyBackpressureSignal({ ...sig, signature: 'bad' })).toBe(false);

      lm.setQueueDepth(10);
      expect(lm.canForward(10, 2500).reason).toMatch(/Queue depth/i);
      expect(lm.getLimits(2500).currentLoad).toBe(100);
    });

    it('AdaptiveRouter: handleBackpressure, selectOptimalPath & hasEclipseResistance handle congested, untrusted, and missing paths', () => {
      const A = createIdentity();
      const B = createIdentity();
      const C = createIdentity();
      const D = createIdentity();

      const topo = new TopologyManager();
      const trust = new TrustScoreManager();
      const router = new AdaptiveRouter(topo, trust);

      topo.processAnnouncement(
        new NeighborAnnouncer(A, '/a').createAnnouncement([
          { did: B.did, signalStrength: 90, latency: 10, transport: 'wifi-direct' },
          { did: C.did, signalStrength: 90, latency: 10, transport: 'wifi-direct' },
        ])
      );
      topo.processAnnouncement(
        new NeighborAnnouncer(B, '/b').createAnnouncement([
          { did: D.did, signalStrength: 90, latency: 10, transport: 'wifi-direct' },
        ])
      );
      topo.processAnnouncement(
        new NeighborAnnouncer(C, '/c').createAnnouncement([
          { did: D.did, signalStrength: 90, latency: 10, transport: 'wifi-direct' },
        ])
      );

      // Untrusted B excluded -> selects C
      trust.flagRoutePoisoning(B.did);
      expect(router.selectOptimalPath(A.did, D.did)).toEqual([C.did, D.did]);

      // All excluded -> returns null
      trust.flagRoutePoisoning(C.did);
      expect(router.selectOptimalPath(A.did, D.did)).toBeNull();
      expect(router.hasEclipseResistance(A.did, D.did, 3)).toBe(false);

      // Expired backpressure is pruned cleanly
      const sigC = new LoadManager(C, { maxQueueDepth: 10 });
      sigC.setQueueDepth(9);
      expect(router.handleBackpressure(sigC.createBackpressureSignal(1000), 500, 1000)).toBe(true);
      // Select optimal path after backpressure expiry (t=2000) still excludes poisoned nodes
      expect(router.selectOptimalPath(A.did, D.did, 2000)).toBeNull();
    });
  });

  describe('Layer 5: Security (TrustScoreManager & sybilDefense.ts)', () => {
    it('TrustScoreManager: recordRelaySuccess, recordMessageDrop, flagRoutePoisoning, thresholds & getRecord', () => {
      const tm = new TrustScoreManager();
      const did = createIdentity().did;

      expect(tm.getRecord(did)).toBeUndefined();
      expect(tm.getScore(did)).toBe(50);
      expect(tm.isAcceptable(did)).toBe(true);
      expect(tm.isPreferred(did)).toBe(false);
      expect(tm.isExcluded(did)).toBe(false);

      for (let i = 0; i < 15; i++) tm.recordRelaySuccess(did);
      expect(tm.isPreferred(did)).toBe(true);
      expect(tm.getRecord(did)?.messagesRelayed).toBe(15);

      for (let i = 0; i < 6; i++) tm.recordMessageDrop(did);
      expect(tm.isAcceptable(did)).toBe(false);
      expect(tm.isExcluded(did)).toBe(true);

      tm.flagRoutePoisoning(did);
      expect(tm.getScore(did)).toBe(0);
    });

    it('mineDIDRegistration & verifyDIDRegistration enforce leading zero PoW and signature', async () => {
      const id = createIdentity();
      const reg = await mineDIDRegistration(id, 3);
      expect(await verifyDIDRegistration(reg, 3)).toBe(true);
      expect(await verifyDIDRegistration(reg, 5)).toBe(false);
      expect(await verifyDIDRegistration({ ...reg, nonce: 'bad' }, 3)).toBe(false);
      expect(await verifyDIDRegistration({ ...reg, signature: 'bad' }, 3)).toBe(false);
    }, 15_000);
  });

  describe('Layer 6: Gateway (gatewayManager.ts & internetBridge.ts)', () => {
    it('MemoryGatewayDHT, createGatewayAnnouncement, verifyGatewayAnnouncement & GatewayManager filter bad sigs & capabilities', async () => {
      const dht = new MemoryGatewayDHT();
      const g1 = createIdentity();
      const g2 = createIdentity();

      const ann1 = createGatewayAnnouncement(g1, { internetBridge: true, dnsResolver: false, contentCache: true }, 100);
      const ann2 = createGatewayAnnouncement(g2, { internetBridge: true, dnsResolver: true, contentCache: false }, 500);
      expect(verifyGatewayAnnouncement(ann1)).toBe(true);
      expect(verifyGatewayAnnouncement({ ...ann1, signature: 'bad' })).toBe(false);

      await dht.announceGateway(ann1);
      await dht.announceGateway(ann2);
      await dht.announceGateway({ ...ann2, deviceDID: createIdentity().did }); // bad signature filtered out

      const gm = new GatewayManager(dht);
      expect((await gm.discoverGateways()).map((g) => g.deviceDID)).toEqual([g2.did, g1.did]);
      expect((await gm.selectBestGateway('contentCache'))?.deviceDID).toBe(g1.did);
      expect(await gm.selectBestGateway('missing' as any)).toBeNull();
    });

    it('InternetBridge & verifySignedCachedContent forward traffic and detect tampered cache items', async () => {
      const gw = createIdentity();
      const bridge = new InternetBridge(gw, {
        forward: async (_u, p) => new Uint8Array([...p, 1]),
      });

      expect(await bridge.forwardToInternet('https://a.test', new Uint8Array([9]))).toEqual(
        new Uint8Array([9, 1])
      );

      const item = bridge.cacheContent('https://a.test/x', new TextEncoder().encode('ok'));
      expect(verifySignedCachedContent(item)).toBe(true);
      expect(verifySignedCachedContent({ ...item, bodyBase64: 'YmFk' })).toBe(false);
      expect(new TextDecoder().decode(bridge.getCachedContent('https://a.test/x')!.body)).toBe('ok');
      expect(bridge.getCachedContent('https://a.test/missing')).toBeNull();
    });
  });

  describe('Layer 7: Transports (BaseRadioTransport, Adapters & TransportManager)', () => {
    it('BaseRadioTransport & all 4 radio subclasses expose range, bandwidth, receive, discover, and availability errors', async () => {
      const driver = createMockRadioDriver(true, ['p1']);
      const wifi = new WiFiDirectTransport(driver);
      const bt = new BluetoothTransport(driver);
      const lora = new LoRaTransport(driver);
      const webrtc = new WebRTCTransport(driver);

      expect(wifi.range).toBe(200);
      expect(bt.range).toBe(100);
      expect(lora.range).toBe(15_000);
      expect(webrtc.range).toBe(Number.POSITIVE_INFINITY);

      await wifi.receive(() => {});
      expect(await bt.discover()).toEqual(['p1']);

      const noDriver = new LoRaTransport();
      expect(noDriver.available).toBe(false);
      expect(await noDriver.discover()).toEqual([]);
      await expect(noDriver.send(new Uint8Array([1]), 'p1')).rejects.toThrow(/unavailable/i);
    });

    it('TransportManager handles registerTransport, getTransport, selectTransport priorities, and send errors', async () => {
      const wifiD = createMockRadioDriver(true, ['p-local']);
      const btD = createMockRadioDriver(true, ['p-local']);
      const rtcD = createMockRadioDriver(true, ['p-inet']);
      const loraD = createMockRadioDriver(true, ['p-rural']);

      const tm = new TransportManager();
      const wifi = new WiFiDirectTransport(wifiD);
      tm.registerTransport(wifi);
      tm.registerTransport(new BluetoothTransport(btD));
      tm.registerTransport(new WebRTCTransport(rtcD));
      tm.registerTransport(new LoRaTransport(loraD));

      expect(tm.getTransport('wifi-direct')).toBe(wifi);
      expect(tm.getTransport('missing' as any)).toBeUndefined();

      expect((await tm.send(new Uint8Array(20_000), 'p-local')).transport).toBe('wifi-direct');
      expect((await tm.send(new Uint8Array(100), 'p-local')).transport).toBe('bluetooth');
      expect((await tm.send(new Uint8Array(100), 'p-inet')).transport).toBe('webrtc');
      expect((await tm.send(new Uint8Array(100), 'p-rural')).transport).toBe('lora');

      await expect(tm.send(new Uint8Array([1]), 'p-unknown')).rejects.toThrow(/fallback/i);
      const fb = vi.fn().mockResolvedValue(undefined);
      expect((await tm.send(new Uint8Array([1]), 'p-unknown', fb)).transport).toBe('multi-hop');
      expect(fb).toHaveBeenCalledTimes(1);

      // Small payload uses WiFi Direct when Bluetooth is absent
      const wifiOnly = new TransportManager();
      wifiOnly.registerTransport(wifi);
      expect((await wifiOnly.selectTransport('p-local', 100)).transport).toBe('wifi-direct');
    });
  });
});
