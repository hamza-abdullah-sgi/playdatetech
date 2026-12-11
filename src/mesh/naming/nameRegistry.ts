/**
 * PlayDateTech Full Mesh Layer 2 — Distributed Naming Registry (/playdate/naming/1.0.0)
 *
 * Replaces centralized DNS/ICANN with self-certifying `.playdate` names stored
 * in a Kademlia DHT, signed by the owner's Ed25519 DID, with deterministic
 * conflict resolution (oldest valid timestamp, then ASCII code-point DID order).
 */

import { signObject, verifyObjectWithDID } from '../../primitives/encryption.js';
import { isValidDID, type PlayDateIdentity } from '../../primitives/identity.js';

export interface PlayDateName {
  label: string; // e.g. "sarah.playdate"
  did: string;
  address: string; // multiaddr
  timestamp: string; // ISO-8601
  ttl: number; // seconds
  action?: 'register' | 'transfer' | 'revoke';
  newOwnerDID?: string;
  previousOwnerDID?: string; // Populated on resolved transfer view to keep signature verifiable
  signature: string;
}

export interface NamingDHTAdapter {
  put(keyHash: string, record: PlayDateName): Promise<void>;
  get(keyHash: string): Promise<PlayDateName[]>;
}

export class MemoryNamingDHT implements NamingDHTAdapter {
  private store = new Map<string, PlayDateName[]>();
  async put(keyHash: string, record: PlayDateName): Promise<void> {
    const list = this.store.get(keyHash) ?? [];
    list.push(record);
    this.store.set(keyHash, list);
  }
  async get(keyHash: string): Promise<PlayDateName[]> {
    return [...(this.store.get(keyHash) ?? [])];
  }
  exportSnapshot(): Record<string, PlayDateName[]> {
    const out: Record<string, PlayDateName[]> = {};
    for (const [k, v] of this.store.entries()) {
      out[k] = v.map((r) => ({ ...r }));
    }
    return out;
  }
  importSnapshot(snapshot: Record<string, PlayDateName[]>): void {
    this.store.clear();
    for (const [k, v] of Object.entries(snapshot)) {
      this.store.set(k, v.map((r) => ({ ...r })));
    }
  }
}

export async function hashNameLabel(label: string): Promise<string> {
  const normalized = normalizePlayDateLabel(label);
  const digest = await globalThis.crypto.subtle.digest(
    'SHA-256',
    new TextEncoder().encode(normalized) as BufferSource
  );
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

export function normalizePlayDateLabel(label: string): string {
  const clean = label.trim().toLowerCase();
  if (!clean.endsWith('.playdate')) {
    return `${clean}.playdate`;
  }
  return clean;
}

const VALID_LABEL_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.playdate$/;

export function isValidPlayDateLabel(label: string): boolean {
  return VALID_LABEL_RE.test(normalizePlayDateLabel(label));
}

export const MAX_NAME_TTL_S = 365 * 86_400; // 1 year cap prevents backdated infinite-TTL hijacks
export const MAX_NAME_FUTURE_SKEW_MS = 300_000; // 5 minutes future clock skew
export const MAX_NAME_BACKDATE_SKEW_MS = 300_000; // 5 minutes backdate tolerance against local anchor

export function isNameRecordExpired(record: PlayDateName, nowMs: number = Date.now()): boolean {
  const publishedMs = new Date(record.timestamp).getTime();
  if (Number.isNaN(publishedMs)) return true;
  if (!Number.isFinite(record.ttl) || record.ttl <= 0 || record.ttl > MAX_NAME_TTL_S) {
    return true;
  }
  if (publishedMs - nowMs > MAX_NAME_FUTURE_SKEW_MS) {
    return true;
  }
  return publishedMs + record.ttl * 1000 <= nowMs;
}

export function verifyNameRecordSignature(record: PlayDateName): boolean {
  if (!record || typeof record !== 'object') return false;
  if (record.previousOwnerDID && record.action === 'transfer') {
    const { signature, previousOwnerDID, ...rest } = record;
    return verifyObjectWithDID({ ...rest, did: previousOwnerDID }, signature, previousOwnerDID);
  }
  const { signature, ...unsigned } = record;
  return verifyObjectWithDID(unsigned, signature, record.did);
}

/**
 * Deterministic conflict resolution per spec Section 2.4 with support for
 * owner-signed `transfer` handovers and `revoke` tombstones:
 * Oldest valid registration establishes initial ownership; only the active owner
 * may renew, transfer to a `newOwnerDID`, or revoke early.
 */
export function resolveWinningRecord(
  records: PlayDateName[],
  nowMs: number = Date.now()
): PlayDateName | null {
  const valid = records.filter(
    (r) => verifyNameRecordSignature(r) && !isNameRecordExpired(r, nowMs)
  );
  if (valid.length === 0) return null;

  // Deterministic timestamp + ASCII codepoint DID ordering (locale-independent)
  const sorted = [...valid].sort((a, b) => {
    const dt = new Date(a.timestamp).getTime() - new Date(b.timestamp).getTime();
    if (dt !== 0) return dt;
    return a.did < b.did ? -1 : a.did > b.did ? 1 : 0;
  });

  let activeOwner: string | null = null;
  let current: PlayDateName | null = null;

  for (const rec of sorted) {
    const action = rec.action ?? 'register';
    if (!activeOwner) {
      if (action === 'register') {
        activeOwner = rec.did;
        current = rec;
      }
      continue;
    }

    if (rec.did !== activeOwner) {
      continue; // Ignore squatters / unauthorized records
    }

    if (action === 'revoke') {
      activeOwner = null;
      current = null;
    } else if (action === 'transfer' && rec.newOwnerDID && isValidDID(rec.newOwnerDID)) {
      activeOwner = rec.newOwnerDID;
      current = {
        ...rec,
        previousOwnerDID: rec.did,
        did: rec.newOwnerDID,
      };
    } else if (action === 'register') {
      current = rec;
    }
  }

  return current;
}

export class NameRegistry {
  private dht: NamingDHTAdapter;

  constructor(dht: NamingDHTAdapter) {
    this.dht = dht;
  }

  async register(
    identity: PlayDateIdentity,
    label: string,
    address: string,
    ttlSeconds: number = 86_400,
    nowMs: number = Date.now()
  ): Promise<{ registered: boolean; record?: PlayDateName; reason?: string }> {
    const normalized = normalizePlayDateLabel(label);
    if (!isValidPlayDateLabel(normalized)) {
      return { registered: false, reason: `Invalid .playdate label: ${label}` };
    }
    if (!Number.isFinite(ttlSeconds) || ttlSeconds <= 0 || ttlSeconds > MAX_NAME_TTL_S) {
      return {
        registered: false,
        reason: `TTL must be between 1 and ${MAX_NAME_TTL_S} seconds`,
      };
    }

    const keyHash = await hashNameLabel(normalized);
    const existing = await this.dht.get(keyHash);
    const currentWinner = resolveWinningRecord(existing, nowMs);

    if (currentWinner && currentWinner.did !== identity.did) {
      return { registered: false, reason: `Name ${normalized} is already registered by another DID` };
    }

    const unsigned = {
      label: normalized,
      did: identity.did,
      address,
      timestamp: new Date(nowMs).toISOString(),
      ttl: ttlSeconds,
    };
    const record: PlayDateName = {
      ...unsigned,
      signature: signObject(unsigned, identity.edSecretKey),
    };

    await this.dht.put(keyHash, record);
    return { registered: true, record };
  }

  async transferName(
    currentOwner: PlayDateIdentity,
    label: string,
    newOwnerDID: string,
    newAddress: string,
    ttlSeconds: number = 86_400,
    nowMs: number = Date.now()
  ): Promise<{ transferred: boolean; record?: PlayDateName; reason?: string }> {
    if (!isValidDID(newOwnerDID)) {
      return { transferred: false, reason: `Invalid newOwnerDID: ${newOwnerDID}` };
    }
    if (!Number.isFinite(ttlSeconds) || ttlSeconds <= 0 || ttlSeconds > MAX_NAME_TTL_S) {
      return {
        transferred: false,
        reason: `TTL must be between 1 and ${MAX_NAME_TTL_S} seconds`,
      };
    }

    const normalized = normalizePlayDateLabel(label);
    const keyHash = await hashNameLabel(normalized);
    const existing = await this.dht.get(keyHash);
    const winner = resolveWinningRecord(existing, nowMs);

    if (!winner || winner.did !== currentOwner.did) {
      return { transferred: false, reason: `Caller does not own ${normalized}` };
    }

    const unsigned: Omit<PlayDateName, 'signature'> = {
      label: normalized,
      did: currentOwner.did,
      address: newAddress,
      timestamp: new Date(nowMs).toISOString(),
      ttl: ttlSeconds,
      action: 'transfer',
      newOwnerDID,
    };
    const record: PlayDateName = {
      ...unsigned,
      signature: signObject(unsigned, currentOwner.edSecretKey),
    };
    await this.dht.put(keyHash, record);
    return { transferred: true, record };
  }

  async revokeName(
    owner: PlayDateIdentity,
    label: string,
    nowMs: number = Date.now()
  ): Promise<{ revoked: boolean; record?: PlayDateName; reason?: string }> {
    const normalized = normalizePlayDateLabel(label);
    const keyHash = await hashNameLabel(normalized);
    const existing = await this.dht.get(keyHash);
    const winner = resolveWinningRecord(existing, nowMs);

    if (!winner || winner.did !== owner.did) {
      return { revoked: false, reason: `Caller does not own ${normalized}` };
    }

    // Ensure revoke tombstone lives at least as long as the revoked record's remaining TTL
    // so long-TTL registrations (up to 365 days) cannot resurrect after 24 hours.
    const maxOwnerExpiryMs = existing
      .filter((r) => verifyNameRecordSignature(r) && !isNameRecordExpired(r, nowMs))
      .reduce((max, r) => Math.max(max, new Date(r.timestamp).getTime() + r.ttl * 1000), nowMs);
    const remainingSec = Math.ceil((maxOwnerExpiryMs - nowMs) / 1000) + 60;
    const revokeTtl = Math.min(MAX_NAME_TTL_S, Math.max(86_400, remainingSec));

    const unsigned: Omit<PlayDateName, 'signature'> = {
      label: normalized,
      did: owner.did,
      address: '',
      timestamp: new Date(nowMs).toISOString(),
      ttl: revokeTtl,
      action: 'revoke',
    };
    const record: PlayDateName = {
      ...unsigned,
      signature: signObject(unsigned, owner.edSecretKey),
    };
    await this.dht.put(keyHash, record);
    return { revoked: true, record };
  }
}
