import { afterEach, describe, expect, it, vi } from 'vitest';
import { runCli, type CliIO } from '../../src/cli.js';
import { createIdentity, exportIdentity } from '../../src/primitives/identity.js';
import { BootstrapRelayManager } from '../../src/relay/bootstrapRelay.js';
import { canRunRelayServer, defaultCheckPublicReachability } from '../../src/relay/capabilityDetection.js';
import { RelayDiscovery } from '../../src/relay/relayDiscovery.js';
import {
  createRelayReservation,
  PLAYDATE_RELAY_NAMESPACE,
  RelayServer,
  type RelayAnnouncement,
  type RelayDHTAdapter,
} from '../../src/relay/relayServer.js';

describe('PlayDateTech Relay & CLI — Complete Method & Error Branch Verification', () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it('runCli covers DEFAULT_IO, invalid argument guards, error catch handler & exit codes', async () => {
    const logSpy = vi.spyOn(console, 'log').mockImplementation(() => {});
    const errSpy = vi.spyOn(console, 'error').mockImplementation(() => {});

    // Exercise default console IO (stdout & stderr)
    expect(await runCli(['--help'])).toBe(0);
    expect(await runCli(['unknown-cmd'])).toBe(1);
    expect(logSpy).toHaveBeenCalled();
    expect(errSpy).toHaveBeenCalled();

    const out: string[] = [];
    const err: string[] = [];
    const io: CliIO = {
      stdout: (l) => out.push(l),
      stderr: (l) => err.push(l),
    };

    expect(await runCli(['pow', 'mine', '0'], io)).toBe(1);
    expect(await runCli(['pow', 'mine', '9'], io)).toBe(1);
    expect(await runCli(['vc', 'issue'], io)).toBe(1);
    expect(await runCli(['vc', 'verify'], io)).toBe(1);
    expect(await runCli(['audit', 'verify'], io)).toBe(1);
    expect(await runCli(['recovery', 'split'], io)).toBe(1);
    expect(await runCli(['recovery', 'combine'], io)).toBe(1);
    expect(await runCli(['unknown-group'], io)).toBe(1);
    // Malformed JSON triggers outer try/catch block -> exit 1
    expect(await runCli(['vc', 'verify', '{not-json'], io)).toBe(1);
    expect(err.length).toBeGreaterThanOrEqual(8);

    const issuer = exportIdentity(createIdentity());
    const subj = createIdentity();
    expect(
      await runCli(
        ['vc', 'issue', JSON.stringify(issuer), subj.did, JSON.stringify({ role: 'relay' })],
        io
      )
    ).toBe(0);
  });

  it('BootstrapRelayManager, capabilityDetection, RelayDiscovery & RelayServer cover error & limit branches', async () => {
    const mgr = new BootstrapRelayManager({
      relays: ['/ip4/1.1.1.1/tcp/4001', '/ip4/2.2.2.2/tcp/4001'],
      dial: async (addr) => {
        if (addr.includes('1.1.1.1')) throw new Error('dial refused');
      },
    });
    const res = await mgr.connect();
    expect(res).toEqual({ connected: true, relay: '/ip4/2.2.2.2/tcp/4001' });
    expect(mgr.getConnectedRelay()).toBe('/ip4/2.2.2.2/tcp/4001');
    expect(await mgr.selectLowestLatencyRelay()).toBe('/ip4/1.1.1.1/tcp/4001'); // default ping=15ms
    mgr.disconnect();
    expect(mgr.getConnectedRelay()).toBeNull();

    const failingMgr = new BootstrapRelayManager({
      relays: ['/ip4/3.3.3.3/tcp/4001'],
      dial: async () => {
        throw new Error('offline');
      },
      ping: async () => {
        throw new Error('timeout');
      },
    });
    expect(await failingMgr.connect()).toEqual({ connected: false });
    expect(await failingMgr.selectLowestLatencyRelay()).toBeNull();

    // capabilityDetection WebRTC constructor throw + Battery API catch
    const prevRTC = (globalThis as Record<string, unknown>).RTCPeerConnection;
    class ThrowingRTC {
      constructor() {
        throw new Error('rtc disabled');
      }
    }
    (globalThis as Record<string, unknown>).RTCPeerConnection = ThrowingRTC;
    try {
      expect(await defaultCheckPublicReachability()).toBe(false);
    } finally {
      (globalThis as Record<string, unknown>).RTCPeerConnection = prevRTC;
    }

    expect(
      await canRunRelayServer({
        getBattery: async () => {
          throw new Error('battery blocked');
        },
        checkPublicReachability: async () => true,
      })
    ).toBe(true);

    // RelayDiscovery measures missing latency & sorts
    const discoveryDht: RelayDHTAdapter = {
      async provide() {},
      async findProviders(ns): Promise<RelayAnnouncement[]> {
        expect(ns).toBe(PLAYDATE_RELAY_NAMESPACE);
        return [
          {
            multiaddr: '/dns4/slow',
            operatorDID: 'did:key:zSlow',
            namespace: PLAYDATE_RELAY_NAMESPACE,
            limits: { maxConnections: 10, maxReservations: 5, durationLimit: 60_000, dataLimit: 32_768 },
            announcedAt: new Date().toISOString(),
          },
          {
            multiaddr: '/dns4/fast',
            operatorDID: 'did:key:zFast',
            namespace: PLAYDATE_RELAY_NAMESPACE,
            limits: { maxConnections: 10, maxReservations: 5, durationLimit: 60_000, dataLimit: 32_768 },
            announcedAt: new Date().toISOString(),
          },
        ];
      },
    };
    const discovery = new RelayDiscovery(discoveryDht, {
      measureLatency: async (addr: string) => (addr.includes('fast') ? 5 : 50),
    });
    const ranked = await discovery.discoverRelays(1000);
    expect(ranked[0].multiaddr).toBe('/dns4/fast');

    // RelayServer PoW/timestamp/capacity rejection branches
    const { mineDIDRegistration } = await import('../../src/mesh/security/sybilDefense.js');
    const relayOp = createIdentity();
    const p1 = createIdentity();
    const p2 = createIdentity();
    const pow1 = await mineDIDRegistration(p1, 1);
    const pow2 = await mineDIDRegistration(p2, 1);
    const dht: RelayDHTAdapter = { provide: async () => {}, findProviders: async () => [] };
    const server = new RelayServer(
      relayOp.did,
      '/ip4/127.0.0.1/tcp/4444',
      dht,
      { maxReservations: 1 },
      { requireSignedReservations: true, powDifficulty: 1 }
    );
    const valid1 = await createRelayReservation(p1, relayOp.did, pow1);
    const valid2 = await createRelayReservation(p2, relayOp.did, pow2);
    // Before start()
    expect((await server.reserveWithProof(valid1)).reason).toBe('Relay server not running');

    await server.start();
    // Mismatched relayDID and powRegistration.did
    expect((await server.reserveWithProof({ ...valid1, relayDID: 'did:key:zOther' })).accepted).toBe(false);
    expect((await server.reserveWithProof({ ...valid1, powRegistration: pow2 })).accepted).toBe(false);
    const staleReq = await createRelayReservation(p1, relayOp.did, pow1, 1000);
    expect((await server.reserveWithProof(staleReq, 999_999)).accepted).toBe(false);

    expect((await server.reserveWithProof(valid1)).accepted).toBe(true);
    expect((await server.reserveWithProof(valid2)).reason).toBe('Max reservations reached');
    await server.stop();
  });
});
