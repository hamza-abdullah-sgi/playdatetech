/**
 * PlayDateTech Full Mesh Layer 5 — Device Trust Score Manager (/playdate/trust/1.0.0)
 *
 * Tracks per-DID routing reliability (0-100, default 50).
 * Thresholds: preferred >= 80, acceptable >= 40, excluded <= 10.
 */

export interface DeviceTrustScore {
  did: string;
  score: number; // 0-100
  messagesRelayed: number;
  messagesDropped: number;
  uptime: number; // 0-100
  poisoned?: boolean;
  lastUpdated: string;
}

export const TRUST_THRESHOLDS = {
  preferred: 80,
  acceptable: 40,
  excluded: 10,
} as const;

const MAX_TRACKED_PEERS = 10_000;

export class TrustScoreManager {
  private scores = new Map<string, DeviceTrustScore>();

  private getOrInit(did: string): DeviceTrustScore {
    let entry = this.scores.get(did);
    if (!entry) {
      while (this.scores.size >= MAX_TRACKED_PEERS) {
        this.scores.delete(this.scores.keys().next().value!);
      }
      entry = {
        did,
        score: 50,
        messagesRelayed: 0,
        messagesDropped: 0,
        uptime: 100,
        lastUpdated: new Date().toISOString(),
      };
      this.scores.set(did, entry);
    }
    return entry;
  }

  recordRelaySuccess(did: string): DeviceTrustScore {
    const entry = this.getOrInit(did);
    entry.messagesRelayed += 1;
    if (!entry.poisoned) {
      entry.score = Math.min(100, entry.score + 2);
    }
    entry.lastUpdated = new Date().toISOString();
    return { ...entry };
  }

  recordMessageDrop(did: string): DeviceTrustScore {
    const entry = this.getOrInit(did);
    entry.messagesDropped += 1;
    entry.score = Math.max(0, entry.score - 15);
    entry.lastUpdated = new Date().toISOString();
    return { ...entry };
  }

  flagRoutePoisoning(did: string): DeviceTrustScore {
    const entry = this.getOrInit(did);
    entry.score = 0;
    entry.poisoned = true;
    entry.lastUpdated = new Date().toISOString();
    return { ...entry };
  }

  getScore(did: string): number {
    return this.scores.get(did)?.score ?? 50;
  }

  isPreferred(did: string): boolean {
    return this.getScore(did) >= TRUST_THRESHOLDS.preferred;
  }

  isAcceptable(did: string): boolean {
    return this.getScore(did) >= TRUST_THRESHOLDS.acceptable;
  }

  isExcluded(did: string): boolean {
    return this.getScore(did) <= TRUST_THRESHOLDS.excluded;
  }

  getRecord(did: string): DeviceTrustScore | undefined {
    const entry = this.scores.get(did);
    return entry ? { ...entry } : undefined;
  }

  exportState(): DeviceTrustScore[] {
    return Array.from(this.scores.values()).map((r) => ({ ...r }));
  }

  importState(records: DeviceTrustScore[]): void {
    this.scores.clear();
    for (const r of records) {
      this.scores.set(r.did, { ...r });
    }
  }
}
