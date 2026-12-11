/**
 * PlayDateTech — Extended Conflict-Free Replicated Data Types (v1.2.0)
 *
 * - CRDTSet (Observed-Remove Set with unique add tags + tombstones)
 * - CRDTCounter (Positive-Negative Counter with per-actor increment/decrement vectors)
 * - CRDTList (Causal Lamport + DID deterministic ordered sequence)
 */

import { decodeUtf8, encodeUtf8 } from './crdtExtensionsHelpers.js';
import { canonicalJson } from './encryption.js';

export interface CRDTSetSnapshot<T = string> {
  adds: Array<{ tag: string; value: T }>;
  removes: string[];
}

export class CRDTSet<T = string> {
  private actorDID: string;
  private seq = 0;
  private adds = new Map<string, T>(); // tag -> value
  private removes = new Set<string>();

  constructor(actorDID: string) {
    this.actorDID = actorDID;
  }

  add(value: T): string {
    this.seq += 1;
    const tag = `${this.actorDID}:${this.seq}:${globalThis.crypto.randomUUID().slice(0, 8)}`;
    this.adds.set(tag, value);
    return tag;
  }

  remove(value: T): number {
    let removed = 0;
    const targetJson = canonicalJson(value);
    for (const [tag, item] of this.adds.entries()) {
      if (!this.removes.has(tag) && canonicalJson(item) === targetJson) {
        this.removes.add(tag);
        removed += 1;
      }
    }
    return removed;
  }

  has(value: T): boolean {
    const targetJson = canonicalJson(value);
    for (const [tag, item] of this.adds.entries()) {
      if (!this.removes.has(tag) && canonicalJson(item) === targetJson) {
        return true;
      }
    }
    return false;
  }

  values(): T[] {
    const seen = new Set<string>();
    const out: T[] = [];
    for (const [tag, item] of this.adds.entries()) {
      if (this.removes.has(tag)) continue;
      const key = canonicalJson(item);
      if (!seen.has(key)) {
        seen.add(key);
        out.push(item);
      }
    }
    return out;
  }

  getSnapshot(): CRDTSetSnapshot<T> {
    return {
      adds: Array.from(this.adds.entries()).map(([tag, value]) => ({ tag, value })),
      removes: Array.from(this.removes),
    };
  }

  merge(remote: CRDTSetSnapshot<T>): void {
    for (const item of remote.adds) {
      if (!this.adds.has(item.tag)) {
        this.adds.set(item.tag, item.value);
      }
    }
    for (const tag of remote.removes) {
      this.removes.add(tag);
    }
  }

  save(): Uint8Array {
    return encodeUtf8(JSON.stringify(this.getSnapshot()));
  }

  loadAndMerge(bytes: Uint8Array): void {
    this.merge(JSON.parse(decodeUtf8(bytes)) as CRDTSetSnapshot<T>);
  }
}

export interface CRDTCounterSnapshot {
  p: Record<string, number>;
  n: Record<string, number>;
}

export class CRDTCounter {
  private actorDID: string;
  private p = new Map<string, number>();
  private n = new Map<string, number>();

  constructor(actorDID: string) {
    this.actorDID = actorDID;
  }

  increment(amount = 1): number {
    if (!Number.isFinite(amount) || amount < 0) throw new Error('Use decrement() for negative values');
    this.p.set(this.actorDID, (this.p.get(this.actorDID) ?? 0) + amount);
    return this.value();
  }

  decrement(amount = 1): number {
    if (!Number.isFinite(amount) || amount < 0) throw new Error('Amount must be non-negative');
    this.n.set(this.actorDID, (this.n.get(this.actorDID) ?? 0) + amount);
    return this.value();
  }

  value(): number {
    let pos = 0;
    let neg = 0;
    for (const v of this.p.values()) pos += v;
    for (const v of this.n.values()) neg += v;
    return pos - neg;
  }

  getSnapshot(): CRDTCounterSnapshot {
    return {
      p: Object.fromEntries(this.p.entries()),
      n: Object.fromEntries(this.n.entries()),
    };
  }

  merge(remote: CRDTCounterSnapshot): void {
    for (const [did, val] of Object.entries(remote.p)) {
      if (!Number.isFinite(val) || val < 0) continue;
      this.p.set(did, Math.max(this.p.get(did) ?? 0, val));
    }
    for (const [did, val] of Object.entries(remote.n)) {
      if (!Number.isFinite(val) || val < 0) continue;
      this.n.set(did, Math.max(this.n.get(did) ?? 0, val));
    }
  }
}

export interface CRDTListElement<T = unknown> {
  id: string;
  clock: number;
  actorDID: string;
  value: T;
  deleted?: boolean;
}

export class CRDTList<T = unknown> {
  private actorDID: string;
  private clock = 0;
  private elements = new Map<string, CRDTListElement<T>>();

  constructor(actorDID: string) {
    this.actorDID = actorDID;
  }

  append(value: T): CRDTListElement<T> {
    this.clock += 1;
    const el: CRDTListElement<T> = {
      id: `${this.clock}:${this.actorDID}:${globalThis.crypto.randomUUID().slice(0, 6)}`,
      clock: this.clock,
      actorDID: this.actorDID,
      value,
    };
    this.elements.set(el.id, el);
    return el;
  }

  deleteById(id: string): boolean {
    const existing = this.elements.get(id);
    if (!existing) return false;
    existing.deleted = true;
    return true;
  }

  toArray(): T[] {
    return Array.from(this.elements.values())
      .filter((e) => !e.deleted)
      .sort((a, b) => {
        if (a.clock !== b.clock) return a.clock - b.clock;
        if (a.actorDID !== b.actorDID) return a.actorDID < b.actorDID ? -1 : 1;
        return a.id < b.id ? -1 : a.id > b.id ? 1 : 0;
      })
      .map((e) => e.value);
  }

  getSnapshot(): CRDTListElement<T>[] {
    return Array.from(this.elements.values()).map((e) => ({ ...e }));
  }

  merge(remote: CRDTListElement<T>[]): void {
    for (const el of remote) {
      this.clock = Math.max(this.clock, el.clock);
      const local = this.elements.get(el.id);
      if (!local) {
        this.elements.set(el.id, { ...el });
      } else if (el.deleted) {
        local.deleted = true;
      }
    }
  }
}
