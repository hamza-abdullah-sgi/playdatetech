/**
 * PlayDateTech Multi-Hop Mesh Relay — Delay-Tolerant Store and Forward
 *
 * Bounds outbound queued messages (max 100, max 64KB, 24h TTL), retries with
 * exponential backoff up to 10 minutes, and supports opt-in epidemic routing.
 */

import naclUtil from 'tweetnacl-util';
const { decodeBase64, encodeBase64 } = naclUtil;
import { STORE_LIMITS, type StoredMessage } from './types.js';

export interface SerializedStoredMessage {
  messageId: string;
  recipientDID: string;
  payloadBase64: string;
  firstAttempt: string;
  lastAttempt: string;
  nextRetryAt: number;
  attempts: number;
  expiresAt: string;
  epidemicOptIn?: boolean;
}

export interface MessageStoreOptions {
  maxMessages?: number;
  maxMessageSize?: number;
  maxAgeMs?: number;
  baseRetryIntervalMs?: number;
  maxRetryIntervalMs?: number;
  onDeliveryFailure?: (messageId: string, reason: string) => void;
}

export class MessageStore {
  private messages = new Map<string, StoredMessage>();
  private maxMessages: number;
  private maxMessageSize: number;
  private maxAgeMs: number;
  private baseRetryIntervalMs: number;
  private maxRetryIntervalMs: number;
  private onDeliveryFailure?: (messageId: string, reason: string) => void;

  constructor(options: MessageStoreOptions = {}) {
    this.maxMessages = options.maxMessages ?? STORE_LIMITS.maxMessages;
    this.maxMessageSize = options.maxMessageSize ?? STORE_LIMITS.maxMessageSize;
    this.maxAgeMs = options.maxAgeMs ?? STORE_LIMITS.maxAge;
    this.baseRetryIntervalMs = options.baseRetryIntervalMs ?? STORE_LIMITS.retryInterval;
    this.maxRetryIntervalMs = options.maxRetryIntervalMs ?? STORE_LIMITS.maxRetryInterval;
    this.onDeliveryFailure = options.onDeliveryFailure;
  }

  store(
    messageId: string,
    recipientDID: string,
    plaintextPayload: Uint8Array,
    options: { nowMs?: number; epidemicOptIn?: boolean } = {}
  ): StoredMessage {
    if (plaintextPayload.length > this.maxMessageSize) {
      throw new Error(
        `Message exceeds maximum size limit (${plaintextPayload.length} > ${this.maxMessageSize} bytes)`
      );
    }

    const nowMs = options.nowMs ?? Date.now();
    this.expireOld(nowMs);

    // Enforce bounded store: evict oldest message first
    while (this.messages.size >= this.maxMessages) {
      this.messages.delete(this.messages.keys().next().value!);
    }

    const isoNow = new Date(nowMs).toISOString();
    const record: StoredMessage = {
      messageId,
      recipientDID,
      plaintextPayload: new Uint8Array(plaintextPayload),
      firstAttempt: isoNow,
      lastAttempt: isoNow,
      nextRetryAt: nowMs + this.baseRetryIntervalMs,
      attempts: 1,
      expiresAt: new Date(nowMs + this.maxAgeMs).toISOString(),
      epidemicOptIn: options.epidemicOptIn ?? false,
    };

    this.messages.set(messageId, record);
    return record;
  }

  confirmDelivery(messageId: string): boolean {
    return this.messages.delete(messageId);
  }

  expireOld(nowMs: number = Date.now()): string[] {
    const expired: string[] = [];
    for (const [id, msg] of this.messages.entries()) {
      if (new Date(msg.expiresAt).getTime() <= nowMs) {
        this.messages.delete(id);
        expired.push(id);
        this.onDeliveryFailure?.(id, 'Message expired (24h TTL)');
      }
    }
    return expired;
  }

  /**
   * Retry all pending messages whose backoff window has elapsed (or force=true when a new neighbor appears).
   */
  async retryPending(
    attemptSend: (msg: StoredMessage) => Promise<boolean>,
    options: { nowMs?: number; force?: boolean } = {}
  ): Promise<{ delivered: string[]; stillPending: number }> {
    const nowMs = options.nowMs ?? Date.now();
    this.expireOld(nowMs);

    const delivered: string[] = [];
    for (const [id, msg] of Array.from(this.messages.entries())) {
      if (!options.force && nowMs < msg.nextRetryAt) {
        continue;
      }

      const ok = await attemptSend(msg);
      if (ok) {
        this.messages.delete(id);
        delivered.push(id);
      } else {
        msg.attempts += 1;
        msg.lastAttempt = new Date(nowMs).toISOString();
        const backoff = Math.min(
          this.baseRetryIntervalMs * Math.pow(2, msg.attempts - 1),
          this.maxRetryIntervalMs
        );
        msg.nextRetryAt = nowMs + backoff;
      }
    }

    return { delivered, stillPending: this.messages.size };
  }

  getPendingMessages(): StoredMessage[] {
    return Array.from(this.messages.values());
  }

  getPendingCount(): number {
    return this.messages.size;
  }

  exportState(): SerializedStoredMessage[] {
    return Array.from(this.messages.values()).map((m) => ({
      messageId: m.messageId,
      recipientDID: m.recipientDID,
      payloadBase64: encodeBase64(m.plaintextPayload),
      firstAttempt: m.firstAttempt,
      lastAttempt: m.lastAttempt,
      nextRetryAt: m.nextRetryAt,
      attempts: m.attempts,
      expiresAt: m.expiresAt,
      epidemicOptIn: m.epidemicOptIn,
    }));
  }

  importState(records: SerializedStoredMessage[], nowMs: number = Date.now()): number {
    this.messages.clear();
    let loaded = 0;
    for (const r of records) {
      if (loaded >= this.maxMessages) break;
      if (new Date(r.expiresAt).getTime() <= nowMs) continue;
      const bytes = decodeBase64(r.payloadBase64);
      if (bytes.length > this.maxMessageSize) continue;
      this.messages.set(r.messageId, {
        messageId: r.messageId,
        recipientDID: r.recipientDID,
        plaintextPayload: bytes,
        firstAttempt: r.firstAttempt,
        lastAttempt: r.lastAttempt,
        nextRetryAt: r.nextRetryAt,
        attempts: r.attempts,
        expiresAt: r.expiresAt,
        epidemicOptIn: r.epidemicOptIn,
      });
      loaded += 1;
    }
    return loaded;
  }
}
