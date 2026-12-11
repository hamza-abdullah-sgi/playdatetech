/**
 * PlayDateTech Full Mesh Layer 2 — Distributed Name Resolver
 *
 * Resolves `.playdate` names via Kademlia DHT with local TTL caching and
 * graceful failure handling.
 */

import {
  hashNameLabel,
  isNameRecordExpired,
  normalizePlayDateLabel,
  resolveWinningRecord,
  type NamingDHTAdapter,
  type PlayDateName,
} from './nameRegistry.js';

export class NameResolver {
  private dht: NamingDHTAdapter;
  private cache = new Map<string, PlayDateName>();

  constructor(dht: NamingDHTAdapter) {
    this.dht = dht;
  }

  isPlayDateName(name: string): boolean {
    return name.trim().toLowerCase().endsWith('.playdate');
  }

  async resolve(
    label: string,
    nowMs: number = Date.now(),
    bypassCache: boolean = false
  ): Promise<PlayDateName | null> {
    const normalized = normalizePlayDateLabel(label);
    const cached = !bypassCache ? this.cache.get(normalized) : undefined;
    if (cached && !isNameRecordExpired(cached, nowMs)) {
      return cached;
    }

    try {
      const keyHash = await hashNameLabel(normalized);
      const records = await this.dht.get(keyHash);
      const winner = resolveWinningRecord(records, nowMs);
      if (winner) {
        this.cache.set(normalized, winner);
      } else {
        this.cache.delete(normalized);
      }
      return winner;
    } catch {
      return null;
    }
  }

  clearCache(): void {
    this.cache.clear();
  }
}
