/**
 * PlayDateTech Enterprise Hardening — Tamper-Evident Audit Log
 *
 * Maintains an append-only, hash-chained, Ed25519-signed log of security-relevant
 * events (identity creation, key rotation, relay bans, credential issuance, etc.).
 */

import { canonicalJson, signObject, verifyObjectWithDID } from './encryption.js';
import type { PlayDateIdentity } from './identity.js';

export interface AuditLogEntry {
  index: number;
  timestamp: string;
  actorDID: string;
  eventType: string;
  details: Record<string, unknown>;
  previousHash: string;
  entryHash: string;
  signature: string;
}

const GENESIS_HASH = '0'.repeat(64);

async function sha256Hex(input: string): Promise<string> {
  const bytes = new TextEncoder().encode(input);
  const digest = await globalThis.crypto.subtle.digest('SHA-256', bytes as BufferSource);
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

function cloneDetails(details: Record<string, unknown>): Record<string, unknown> {
  return JSON.parse(JSON.stringify(details)) as Record<string, unknown>;
}

export class TamperEvidentAuditLog {
  private entries: AuditLogEntry[] = [];
  private appendQueue: Promise<unknown> = Promise.resolve();

  async append(
    identity: PlayDateIdentity,
    eventType: string,
    details: Record<string, unknown> = {}
  ): Promise<AuditLogEntry> {
    const task = async (): Promise<AuditLogEntry> => {
      const index = this.entries.length;
      const previousHash = index === 0 ? GENESIS_HASH : this.entries[index - 1].entryHash;
      const timestamp = new Date().toISOString();

      const body = {
        index,
        timestamp,
        actorDID: identity.did,
        eventType,
        details: cloneDetails(details),
        previousHash,
      };

      const entryHash = await sha256Hex(canonicalJson(body));
      const signature = signObject({ ...body, entryHash }, identity.edSecretKey);

      const entry: AuditLogEntry = {
        ...body,
        entryHash,
        signature,
      };

      this.entries.push(entry);
      return { ...entry, details: cloneDetails(entry.details) };
    };

    const next = this.appendQueue.then(task, task);
    this.appendQueue = next.then(
      () => undefined,
      () => undefined
    );
    return next;
  }

  getEntries(): readonly AuditLogEntry[] {
    return this.entries;
  }

  exportEntries(): AuditLogEntry[] {
    return this.entries.map((e) => ({ ...e, details: cloneDetails(e.details) }));
  }

  async importEntries(
    entries: AuditLogEntry[]
  ): Promise<{ valid: boolean; failedIndex?: number; reason?: string }> {
    const candidate = new TamperEvidentAuditLog();
    candidate.entries = entries.map((e) => ({ ...e, details: cloneDetails(e.details) }));
    const check = await candidate.verifyChain();
    if (check.valid) {
      this.entries = candidate.entries;
    }
    return check;
  }

  /**
   * Verify the entire hash chain and every Ed25519 signature.
   */
  async verifyChain(): Promise<{ valid: boolean; failedIndex?: number; reason?: string }> {
    for (let i = 0; i < this.entries.length; i++) {
      const entry = this.entries[i];
      const expectedPrev = i === 0 ? GENESIS_HASH : this.entries[i - 1].entryHash;
      if (entry.index !== i || entry.previousHash !== expectedPrev) {
        return { valid: false, failedIndex: i, reason: 'Broken hash chain linkage' };
      }

      const body = {
        index: entry.index,
        timestamp: entry.timestamp,
        actorDID: entry.actorDID,
        eventType: entry.eventType,
        details: entry.details,
        previousHash: entry.previousHash,
      };

      const expectedHash = await sha256Hex(canonicalJson(body));
      if (expectedHash !== entry.entryHash) {
        return { valid: false, failedIndex: i, reason: 'Entry hash mismatch (tampered data)' };
      }

      const sigValid = verifyObjectWithDID(
        { ...body, entryHash: entry.entryHash },
        entry.signature,
        entry.actorDID
      );
      if (!sigValid) {
        return { valid: false, failedIndex: i, reason: 'Invalid Ed25519 signature' };
      }
    }
    return { valid: true };
  }
}
