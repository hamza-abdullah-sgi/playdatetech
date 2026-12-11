/**
 * PlayDateTech Primitive 04 — Conflict-Free Replicated Data Type (CRDT) Sync
 *
 * Implements a deterministic Last-Write-Wins Element Map (LWW-Map) CRDT with
 * Lamport logical clocks and DID tie-breaking:
 * - Commutative, associative, idempotent merge(A, B) === merge(B, A)
 * - Preserves independent concurrent field edits across offline partitions
 * - Compact binary save/load for P2P and mesh synchronization
 */

export interface CRDTRegister<T = unknown> {
  value: T;
  clock: number;
  actorDID: string;
  updatedAt: number;
  deleted?: boolean;
}

export interface CRDTStateSnapshot {
  version: '1.0';
  actorDID: string;
  clock: number;
  entries: Record<string, CRDTRegister>;
}

const FORBIDDEN_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

export class CRDTSyncDoc {
  private actorDID: string;
  private clock = 0;
  private entries = new Map<string, CRDTRegister>();

  constructor(actorDID: string) {
    this.actorDID = actorDID;
  }

  /**
   * Set a key in the CRDT document, advancing the local Lamport clock.
   */
  set<T>(key: string, value: T): CRDTRegister<T> {
    if (FORBIDDEN_KEYS.has(key)) throw new Error(`Forbidden CRDT key: ${key}`);
    this.clock += 1;
    const reg: CRDTRegister<T> = {
      value,
      clock: this.clock,
      actorDID: this.actorDID,
      updatedAt: Date.now(),
      deleted: false,
    };
    this.entries.set(key, reg);
    return reg;
  }

  /**
   * Tombstone-delete a key so deletions converge cleanly across offline replicas.
   */
  delete(key: string): void {
    this.clock += 1;
    this.entries.set(key, {
      value: null,
      clock: this.clock,
      actorDID: this.actorDID,
      updatedAt: Date.now(),
      deleted: true,
    });
  }

  /**
   * Get the current non-deleted value for a key.
   */
  get<T = unknown>(key: string): T | undefined {
    const reg = this.entries.get(key);
    if (!reg || reg.deleted) return undefined;
    return reg.value as T;
  }

  /**
   * Return all active key-value pairs as a plain object.
   */
  toObject(): Record<string, unknown> {
    const result: Record<string, unknown> = {};
    for (const [key, reg] of this.entries.entries()) {
      if (!reg.deleted) {
        result[key] = reg.value;
      }
    }
    return result;
  }

  /**
   * Export snapshot for persistence or P2P sync.
   */
  getSnapshot(): CRDTStateSnapshot {
    const entries: Record<string, CRDTRegister> = {};
    for (const [k, v] of this.entries.entries()) {
      entries[k] = { ...v };
    }
    return {
      version: '1.0',
      actorDID: this.actorDID,
      clock: this.clock,
      entries,
    };
  }

  getClock(): number {
    return this.clock;
  }

  /**
   * Return the highest observed Lamport clock per actorDID (version vector) for sound multi-replica delta sync.
   */
  getVersionVector(): Record<string, number> {
    const vector: Record<string, number> = {};
    for (const reg of this.entries.values()) {
      vector[reg.actorDID] = Math.max(vector[reg.actorDID] ?? 0, reg.clock);
    }
    return vector;
  }

  /**
   * Export all entries unseen by a remote replica's per-actor version vector (safe across N > 2 replicas).
   */
  diffSinceVector(remoteVector: Record<string, number>): CRDTStateSnapshot {
    const entries: Record<string, CRDTRegister> = {};
    for (const [k, v] of this.entries.entries()) {
      const seenForActor = remoteVector[v.actorDID] ?? 0;
      if (v.clock > seenForActor) {
        entries[k] = { ...v };
      }
    }
    return {
      version: '1.0',
      actorDID: this.actorDID,
      clock: this.clock,
      entries,
    };
  }

  /**
   * Export only entries updated strictly after `sinceClock` for 2-party local watermark delta synchronization.
   * For multi-replica (N > 2) synchronization, prefer `getVersionVector()` + `diffSinceVector()`.
   */
  diffSince(sinceClock: number): CRDTStateSnapshot {
    const entries: Record<string, CRDTRegister> = {};
    for (const [k, v] of this.entries.entries()) {
      if (v.clock > sinceClock) {
        entries[k] = { ...v };
      }
    }
    return {
      version: '1.0',
      actorDID: this.actorDID,
      clock: this.clock,
      entries,
    };
  }

  /**
   * Merge a remote snapshot deterministically.
   * Pure Lamport tie-breaking order: higher Lamport clock -> lexicographically greater actorDID
   * (immune to wall-clock skew).
   */
  merge(remote: CRDTStateSnapshot): string[] {
    const changedKeys: string[] = [];
    if (Number.isFinite(remote.clock)) {
      this.clock = Math.max(this.clock, remote.clock);
    }

    for (const [key, remoteReg] of Object.entries(remote.entries)) {
      if (FORBIDDEN_KEYS.has(key)) continue;
      const localReg = this.entries.get(key);
      if (!localReg || this.isRemoteNewer(localReg, remoteReg)) {
        this.entries.set(key, { ...remoteReg });
        changedKeys.push(key);
      }
    }
    return changedKeys;
  }

  private isRemoteNewer(local: CRDTRegister, remote: CRDTRegister): boolean {
    if (remote.clock !== local.clock) {
      return remote.clock > local.clock;
    }
    return remote.actorDID > local.actorDID;
  }

  /**
   * Serialize state to Uint8Array for binary wire transport.
   */
  save(): Uint8Array {
    return new TextEncoder().encode(JSON.stringify(this.getSnapshot()));
  }

  /**
   * Load and merge binary state from a remote replica.
   */
  loadAndMerge(bytes: Uint8Array): string[] {
    const snapshot = JSON.parse(new TextDecoder().decode(bytes)) as CRDTStateSnapshot;
    return this.merge(snapshot);
  }
}
