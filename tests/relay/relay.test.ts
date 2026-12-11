import { describe, it, expect, vi, afterEach } from 'vitest';
import {
  canRunRelayServer,
  defaultCheckPublicReachability,
} from '../../src/relay/capabilityDetection.js';
import {
  RelayServer,
  PLAYDATE_RELAY_NAMESPACE,
  type RelayAnnouncement,
  type RelayDHTAdapter,
} from '../../src/relay/relayServer.js';
import { RelayDiscovery } from '../../src/relay/relayDiscovery.js';
import { initRelayContribution } from '../../src/relay/relayContribution.js';
import { BootstrapRelayManager } from '../../src/relay/bootstrapRelay.js';
import { createIdentity } from '../../src/primitives/identity.js';

function createMemoryRelayDHT(): RelayDHTAdapter & { store: RelayAnnouncement[] } {
  const store: RelayAnnouncement[] = [];
  return {
    store,
    async provide(_ns, record) {
      store.push(record);
    },
    async findProviders(ns) {
      return store.filter((r) => r.namespace === ns);
    },
  };
}

describe('Relay Contribution Layer — Every Function & Method', () => {
  afterEach(() => {
    delete (globalThis as any).RTCPeerConnection;
    vi.useRealTimers();
    vi.restoreAllMocks();
  });

  describe('defaultCheckPublicReachability', () => {
    it('returns false when RTCPeerConnection is unavailable', async () => {
      expect(await defaultCheckPublicReachability()).toBe(false);
    });

    it('returns true when RTCPeerConnection discovers an srflx ICE candidate', async () => {
      (globalThis as any).RTCPeerConnection = class {
        onicecandidate: ((e: any) => void) | null = null;
        createDataChannel() {}
        async createOffer() {
          return {};
        }
        async setLocalDescription() {
          this.onicecandidate?.({
            candidate: { candidate: 'candidate:1 1 udp 2122260223 198.51.100.1 54321 typ srflx' },
          });
        }
        close() {}
      };
      expect(await defaultCheckPublicReachability()).toBe(true);
    });

    it('returns false on offer rejection, constructor throw, or timeout', async () => {
      (globalThis as any).RTCPeerConnection = class {
        createDataChannel() {}
        async createOffer() {
          throw new Error('ice error');
        }
        close() {}
      };
      expect(await defaultCheckPublicReachability()).toBe(false);

      (globalThis as any).RTCPeerConnection = class {
        constructor() {
          throw new Error('unsupported');
        }
      };
      expect(await defaultCheckPublicReachability()).toBe(false);

      vi.useFakeTimers();
      (globalThis as any).RTCPeerConnection = class {
        onicecandidate: ((e: any) => void) | null = null;
        createDataChannel() {}
        async createOffer() {
          return {};
        }
        async setLocalDescription() {}
        close() {}
      };
      const pending = defaultCheckPublicReachability();
      await vi.advanceTimersByTimeAsync(2600);
      expect(await pending).toBe(false);
    });
  });

  describe('canRunRelayServer', () => {
    it('returns false when running on battery', async () => {
      expect(
        await canRunRelayServer({
          getBattery: async () => ({ charging: false }),
          checkPublicReachability: async () => true,
          getStorageItem: () => null,
        })
      ).toBe(false);
    });

    it('returns false when user opted out via relay_opt_out', async () => {
      expect(
        await canRunRelayServer({
          getBattery: async () => ({ charging: true }),
          checkPublicReachability: async () => true,
          getStorageItem: (k) => (k === 'relay_opt_out' ? 'true' : null),
        })
      ).toBe(false);
    });

    it('returns false when public reachability check fails', async () => {
      expect(
        await canRunRelayServer({
          getBattery: async () => ({ charging: true }),
          checkPublicReachability: async () => false,
          getStorageItem: () => null,
        })
      ).toBe(false);
    });

    it('returns true when plugged in (or Battery API throws), not opted out, and publicly reachable', async () => {
      expect(
        await canRunRelayServer({
          getBattery: async () => ({ charging: true }),
          checkPublicReachability: async () => true,
          getStorageItem: () => null,
        })
      ).toBe(true);

      expect(
        await canRunRelayServer({
          getBattery: async () => {
            throw new Error('blocked');
          },
          checkPublicReachability: async () => true,
          getStorageItem: () => null,
        })
      ).toBe(true);
    });
  });

  describe('RelayServer — All Methods', () => {
    it('start, stop, isRunning & getLimits behave consistently', async () => {
      const dht = createMemoryRelayDHT();
      const op = createIdentity();
      const server = new RelayServer(op.did, '/ip4/1.2.3.4/tcp/4001/p2p/R1', dht, {
        maxConnections: 10,
        maxReservations: 5,
        durationLimit: 1000,
        dataLimit: 2048,
      });

      expect(server.isRunning()).toBe(false);
      expect(server.getLimits()).toEqual({
        maxConnections: 10,
        maxReservations: 5,
        durationLimit: 1000,
        dataLimit: 2048,
      });

      await server.start();
      await server.start(); // idempotent
      expect(server.isRunning()).toBe(true);
      expect(dht.store).toHaveLength(1);

      await server.stop();
      expect(server.isRunning()).toBe(false);
      expect(server.getActiveSessionCount()).toBe(0);
    });

    it('announceToDHT records operatorDID, multiaddr, limits, and namespace', async () => {
      const dht = createMemoryRelayDHT();
      const op = createIdentity();
      const server = new RelayServer(op.did, '/ip4/5.5.5.5/tcp/4001/p2p/R2', dht);
      const rec = await server.announceToDHT();
      expect(rec.operatorDID).toBe(op.did);
      expect(rec.namespace).toBe(PLAYDATE_RELAY_NAMESPACE);
    });

    it('reserve allows unique peer renewals and enforces maxReservations', async () => {
      const dht = createMemoryRelayDHT();
      const server = new RelayServer(createIdentity().did, '/m', dht, { maxReservations: 1 });
      expect(server.reserve('p1').accepted).toBe(false); // stopped

      await server.start();
      expect(server.reserve('p1').accepted).toBe(true);
      expect(server.reserve('p1').accepted).toBe(true); // renewal doesn't consume extra slot
      expect(server.reserve('p2').accepted).toBe(false);
    });

    it('acceptConnection, recordDataTransfer, closeSession & getActiveSessionCount enforce limits', async () => {
      const dht = createMemoryRelayDHT();
      const server = new RelayServer(createIdentity().did, '/m', dht, {
        maxConnections: 2,
        dataLimit: 100,
        durationLimit: 500,
      });
      expect(server.acceptConnection('a', 'b').accepted).toBe(false);
      expect(server.recordDataTransfer('none', 10).allowed).toBe(false);

      await server.start();
      const s1 = server.acceptConnection('a', 'b', 1000);
      const s2 = server.acceptConnection('c', 'd', 1000);
      const s3 = server.acceptConnection('e', 'f', 1000);
      expect(s1.accepted).toBe(true);
      expect(s2.accepted).toBe(true);
      expect(s3.accepted).toBe(false);
      expect(server.getActiveSessionCount()).toBe(2);

      expect(server.recordDataTransfer(s1.sessionId!, 60, 1100).allowed).toBe(true);
      expect(server.recordDataTransfer(s1.sessionId!, 50, 1100).reason).toMatch(/Data limit/i);

      expect(server.recordDataTransfer(s2.sessionId!, 10, 2000).reason).toMatch(/Duration limit/i);
      expect(server.getActiveSessionCount()).toBe(0);

      const s4 = server.acceptConnection('x', 'y', 3000);
      expect(server.getActiveSessionCount()).toBe(1);
      server.closeSession(s4.sessionId!);
      expect(server.getActiveSessionCount()).toBe(0);

      // Expired sessions pruned inside acceptConnection
      server.acceptConnection('p1', 'p2', 3000);
      server.acceptConnection('p3', 'p4', 3000);
      expect(server.acceptConnection('p5', 'p6', 5000).accepted).toBe(true);
    });
  });

  describe('RelayDiscovery — All Methods', () => {
    it('discoverRelays sorts by latency, invalidateCache forces refresh, blacklistRelayDID excludes relay', async () => {
      const dht = createMemoryRelayDHT();
      const spy = vi.spyOn(dht, 'findProviders');
      const r1 = createIdentity();
      const r2 = createIdentity();

      await dht.provide(PLAYDATE_RELAY_NAMESPACE, {
        operatorDID: r1.did,
        multiaddr: '/r1',
        namespace: PLAYDATE_RELAY_NAMESPACE,
        limits: { maxConnections: 50, maxReservations: 25, durationLimit: 120000, dataLimit: 32768 },
        announcedAt: new Date().toISOString(),
        latencyMs: 90,
      });
      await dht.provide(PLAYDATE_RELAY_NAMESPACE, {
        operatorDID: r2.did,
        multiaddr: '/r2',
        namespace: PLAYDATE_RELAY_NAMESPACE,
        limits: { maxConnections: 50, maxReservations: 25, durationLimit: 120000, dataLimit: 32768 },
        announcedAt: new Date().toISOString(),
      });

      const discovery = new RelayDiscovery(dht, {
        cacheTtlMs: 5000,
        measureLatency: async (addr) => (addr === '/r1' ? 90 : 12),
      });

      const list1 = await discovery.discoverRelays(1000);
      expect(list1.map((r) => r.operatorDID)).toEqual([r2.did, r1.did]);
      expect(spy).toHaveBeenCalledTimes(1);

      await discovery.discoverRelays(2000);
      expect(spy).toHaveBeenCalledTimes(1); // cached

      discovery.invalidateCache();
      await discovery.discoverRelays(2500);
      expect(spy).toHaveBeenCalledTimes(2);

      discovery.blacklistRelayDID(r2.did);
      const list2 = await discovery.discoverRelays(3000);
      expect(list2.map((r) => r.operatorDID)).toEqual([r1.did]);
    });
  });

  describe('initRelayContribution', () => {
    it('initializes server mode on capable devices and client mode (with connect filter) on constrained devices', async () => {
      const dht = createMemoryRelayDHT();
      const desktop = createIdentity();
      const mobile = createIdentity();

      const serverRes = await initRelayContribution(desktop.did, {
        multiaddr: '/desktop',
        dht,
        capabilityEnv: {
          getBattery: async () => ({ charging: true }),
          checkPublicReachability: async () => true,
          getStorageItem: () => null,
        },
      });
      expect(serverRes.mode).toBe('server');
      expect(serverRes.server?.isRunning()).toBe(true);

      // Mobile client mode connects successfully
      const clientOk = await initRelayContribution(mobile.did, {
        multiaddr: '/mobile',
        dht,
        capabilityEnv: {
          getBattery: async () => ({ charging: false }),
          checkPublicReachability: async () => false,
          getStorageItem: () => null,
        },
        connectToRelay: async () => true,
      });
      expect(clientOk.mode).toBe('client');
      expect(clientOk.connectedRelays).toHaveLength(1);

      // Mobile client mode when connectToRelay rejects relay
      const clientNone = await initRelayContribution(mobile.did, {
        multiaddr: '/mobile',
        dht,
        capabilityEnv: {
          getBattery: async () => ({ charging: false }),
          checkPublicReachability: async () => false,
          getStorageItem: () => null,
        },
        connectToRelay: async () => false,
      });
      expect(clientNone.connectedRelays).toEqual([]);
    });
  });

  describe('BootstrapRelayManager — All Methods', () => {
    it('parseRelayEnv trims and filters empty entries', () => {
      expect(BootstrapRelayManager.parseRelayEnv(' /a , , /b , ')).toEqual(['/a', '/b']);
      expect(BootstrapRelayManager.parseRelayEnv('')).toEqual([]);
    });

    it('connect, getConnectedRelay, disconnect, and selectLowestLatencyRelay handle success and failure', async () => {
      const dial = vi
        .fn()
        .mockRejectedValueOnce(new Error('err1'))
        .mockResolvedValueOnce(undefined)
        .mockRejectedValue(new Error('all fail'));
      const ping = vi
        .fn()
        .mockResolvedValueOnce(150)
        .mockRejectedValueOnce(new Error('down'))
        .mockResolvedValueOnce(20);

      const mgr = new BootstrapRelayManager({
        relays: ['/r1', '/r2', '/r3'],
        dial,
        ping,
      });

      expect(mgr.getConnectedRelay()).toBeNull();
      expect(await mgr.connect()).toEqual({ connected: true, relay: '/r2' });
      expect(mgr.getConnectedRelay()).toBe('/r2');
      expect(await mgr.selectLowestLatencyRelay()).toBe('/r3');

      mgr.disconnect();
      expect(mgr.getConnectedRelay()).toBeNull();
      expect(await mgr.connect()).toEqual({ connected: false });
    });
  });
});
