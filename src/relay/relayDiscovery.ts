/**
 * PlayDateTech Relay Contribution Layer — Relay Discovery
 *
 * Queries the Kademlia DHT under /playdate/relay/1.0.0, sorts relays by latency,
 * excludes blacklisted DIDs, and caches results for 5 minutes.
 */

import {
  PLAYDATE_RELAY_NAMESPACE,
  verifyRelayAnnouncement,
  type RelayAnnouncement,
  type RelayDHTAdapter,
} from './relayServer.js';

export interface RelayDiscoveryOptions {
  cacheTtlMs?: number;
  queryTimeoutMs?: number;
  requireSignedAnnouncements?: boolean;
  measureLatency?: (multiaddr: string) => Promise<number>;
}

const DEFAULT_CACHE_TTL_MS = 5 * 60 * 1000; // 5 minutes
const DEFAULT_QUERY_TIMEOUT_MS = 10_000;

export class RelayDiscovery {
  private dht: RelayDHTAdapter;
  private cacheTtlMs: number;
  private queryTimeoutMs: number;
  private requireSignedAnnouncements: boolean;
  private measureLatency: (multiaddr: string) => Promise<number>;
  private cache: { expiresAt: number; relays: RelayAnnouncement[] } | null = null;
  private blacklist = new Set<string>();

  constructor(dht: RelayDHTAdapter, options: RelayDiscoveryOptions = {}) {
    this.dht = dht;
    this.cacheTtlMs = options.cacheTtlMs ?? DEFAULT_CACHE_TTL_MS;
    this.queryTimeoutMs = options.queryTimeoutMs ?? DEFAULT_QUERY_TIMEOUT_MS;
    this.requireSignedAnnouncements = options.requireSignedAnnouncements ?? false;
    this.measureLatency = options.measureLatency ?? (async () => 25);
  }

  blacklistRelayDID(did: string): void {
    this.blacklist.add(did);
    this.invalidateCache();
  }

  invalidateCache(): void {
    this.cache = null;
  }

  async discoverRelays(nowMs: number = Date.now()): Promise<RelayAnnouncement[]> {
    if (this.cache && nowMs < this.cache.expiresAt) {
      return this.cache.relays;
    }

    const providers = await this.dht.findProviders(PLAYDATE_RELAY_NAMESPACE, {
      timeout: this.queryTimeoutMs,
    });

    const filtered = providers.filter((p) => {
      if (this.blacklist.has(p.operatorDID)) return false;
      if (p.signature !== undefined) {
        return verifyRelayAnnouncement(p);
      }
      return !this.requireSignedAnnouncements;
    });

    // Always measure latency locally rather than trusting self-reported latencyMs from untrusted peers
    const measured = await Promise.all(
      filtered.map(async (relay) => {
        const probed = await this.measureLatency(relay.multiaddr);
        const latencyMs = Number.isFinite(probed) && probed >= 0 ? probed : Infinity;
        return { ...relay, latencyMs };
      })
    );

    measured.sort((a, b) => a.latencyMs - b.latencyMs);

    this.cache = {
      expiresAt: nowMs + this.cacheTtlMs,
      relays: measured,
    };

    return measured;
  }
}
