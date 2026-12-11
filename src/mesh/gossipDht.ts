/**
 * PlayDateTech — Gossip-Replicated Naming DHT Adapter (v1.2.0)
 *
 * Implements NamingDHTAdapter with signed record deduplication and peer
 * gossip replication (`exportGossipBatch` / `mergeGossipBatch`) so .playdate
 * records synchronize across disconnected clusters without a central DHT.
 */

import {
  hashNameLabel,
  isNameRecordExpired,
  MAX_NAME_BACKDATE_SKEW_MS,
  MemoryNamingDHT,
  resolveWinningRecord,
  verifyNameRecordSignature,
  type PlayDateName,
} from './naming/nameRegistry.js';

export class GossipNamingDHT extends MemoryNamingDHT {
  /**
   * Export all stored name records for peer-to-peer state gossip.
   */
  exportGossipBatch(): PlayDateName[] {
    const out: PlayDateName[] = [];
    for (const list of Object.values(this.exportSnapshot())) {
      out.push(...list);
    }
    return out;
  }

  /**
   * Validate signatures, TTLs, and backdate bounds against anchored owners and competing
   * records within the same gossip batch, then merge without duplicates.
   */
  async mergeGossipBatch(records: PlayDateName[], nowMs: number = Date.now()): Promise<number> {
    let added = 0;
    // Process newest records first so freshly registered legitimate records anchor before
    // older backdated hijack records arriving in the same batch on a newly joined node.
    const ordered = [...records].sort(
      (a, b) => new Date(b.timestamp).getTime() - new Date(a.timestamp).getTime()
    );

    for (const rec of ordered) {
      if (!verifyNameRecordSignature(rec) || isNameRecordExpired(rec, nowMs)) continue;
      const keyHash = await hashNameLabel(rec.label);
      const existing = await this.get(keyHash);
      const currentWinner = resolveWinningRecord(existing, nowMs);
      const recTs = new Date(rec.timestamp).getTime();

      // Mitigate timestamp-backdating hijacks: if an active valid owner is already anchored locally,
      // reject competing 'register' records from another DID claiming an earlier timestamp.
      if (
        currentWinner &&
        (rec.action ?? 'register') === 'register' &&
        rec.did !== currentWinner.did &&
        (recTs < nowMs - MAX_NAME_BACKDATE_SKEW_MS || recTs < new Date(currentWinner.timestamp).getTime())
      ) {
        continue;
      }

      const duplicate = existing.some(
        (e) =>
          e.signature === rec.signature &&
          e.did === rec.did &&
          e.timestamp === rec.timestamp
      );
      if (!duplicate) {
        await this.put(keyHash, rec);
        added += 1;
      }
    }
    return added;
  }
}
