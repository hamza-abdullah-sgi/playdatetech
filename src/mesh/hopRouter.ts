/**
 * PlayDateTech Multi-Hop Mesh Relay — Hop Router
 *
 * Receives routing envelopes, validates TTL, signature, payload size, and bounded
 * replay cache (60s), unwraps one authenticated onion layer, and either delivers
 * locally or forwards with fresh per-hop messageId and sealed metadata (no plaintext
 * hopPath or final recipientId in transit).
 */

import nacl from 'tweetnacl';
import naclUtil from 'tweetnacl-util';
import { signObject, verifyObjectWithDID } from '../primitives/encryption.js';
import type { PlayDateIdentity } from '../primitives/identity.js';
import type { LoadManager } from './congestion/loadManager.js';
import type { TrustScoreManager } from './security/trustScoreManager.js';
import { unwrapOnionLayer } from './onionEncryption.js';
import type { MeshRoutingEnvelope } from './types.js';

const { encodeBase64 } = naclUtil;

export interface HopRouterCallbacks {
  forwardEnvelope: (nextHopDID: string, envelope: MeshRoutingEnvelope) => Promise<void>;
  onLocalDelivery: (
    messageId: string,
    senderDID: string,
    payload: Uint8Array,
    reversePath?: string[]
  ) => Promise<void> | void;
  onDeliveryConfirmed?: (messageId: string) => void;
}

export interface HopRouterOptions {
  replayWindowMs?: number;
  maxMessageAgeMs?: number;
  maxClockSkewMs?: number;
  maxReplayCacheEntries?: number;
  loadManager?: LoadManager;
  trustManager?: TrustScoreManager;
}

export class HopRouter {
  private identity: PlayDateIdentity;
  private callbacks: HopRouterCallbacks;
  private seenMessageIds = new Map<string, number>(); // messageId -> expiresAt
  private replayWindowMs: number;
  private maxMessageAgeMs: number;
  private maxClockSkewMs: number;
  private maxReplayCacheEntries: number;
  private loadManager?: LoadManager;
  private trustManager?: TrustScoreManager;
  private forwardedCount = 0;
  private deliveredCount = 0;

  constructor(
    identity: PlayDateIdentity,
    callbacks: HopRouterCallbacks,
    replayWindowOrOptions: number | HopRouterOptions = 60_000
  ) {
    this.identity = identity;
    this.callbacks = callbacks;
    const opts: HopRouterOptions =
      typeof replayWindowOrOptions === 'number'
        ? { replayWindowMs: replayWindowOrOptions }
        : replayWindowOrOptions;
    this.replayWindowMs = opts.replayWindowMs ?? 60_000;
    this.maxMessageAgeMs = opts.maxMessageAgeMs ?? this.replayWindowMs;
    this.maxClockSkewMs = opts.maxClockSkewMs ?? 300_000;
    this.maxReplayCacheEntries = opts.maxReplayCacheEntries ?? 10_000;
    this.loadManager = opts.loadManager;
    this.trustManager = opts.trustManager;
  }

  setPolicyManagers(managers: { loadManager?: LoadManager; trustManager?: TrustScoreManager }): void {
    if (managers.loadManager !== undefined) this.loadManager = managers.loadManager;
    if (managers.trustManager !== undefined) this.trustManager = managers.trustManager;
  }

  isLocalRecipient(recipientDID: string): boolean {
    return recipientDID === this.identity.did;
  }

  private hashPayload(payload: Uint8Array): string {
    const bytes = payload instanceof Uint8Array ? payload : new Uint8Array(payload);
    return encodeBase64(nacl.hash(bytes));
  }

  /**
   * Sign a routing envelope for the next hop using this node's Ed25519 key.
   */
  signEnvelope(envelope: Omit<MeshRoutingEnvelope, 'signature' | 'signerDID'>): MeshRoutingEnvelope {
    const core = {
      messageId: envelope.messageId,
      senderId: envelope.senderId,
      recipientId: envelope.recipientId,
      hopPath: envelope.hopPath,
      ttl: envelope.ttl,
      timestamp: envelope.timestamp,
      payloadHash: this.hashPayload(envelope.payload),
      payloadSize: envelope.payloadSize,
    };
    return {
      ...envelope,
      signerDID: this.identity.did,
      signature: signObject(core, this.identity.edSecretKey),
    };
  }

  /**
   * Validate envelope TTL, payload size, timestamp (aligned with replay cache TTL), signature, trust, and replay protection.
   */
  validateEnvelope(envelope: MeshRoutingEnvelope, nowMs: number = Date.now()): boolean {
    this.pruneReplayCache(nowMs);

    if (!envelope.messageId || !Number.isInteger(envelope.ttl) || envelope.ttl <= 0 || envelope.ttl > 16) {
      return false;
    }

    if (envelope.payloadSize !== envelope.payload.length) {
      return false;
    }

    // Replay check
    if (this.seenMessageIds.has(envelope.messageId)) {
      return false;
    }

    // Timestamp sanity check aligned with replay cache TTL so expired cache entries cannot be replayed
    const ts = new Date(envelope.timestamp).getTime();
    if (Number.isNaN(ts) || nowMs - ts > this.maxMessageAgeMs || ts - nowMs > this.maxClockSkewMs) {
      return false;
    }

    // Signature verification over full payload SHA-512 hash
    const signer = envelope.signerDID;
    if (!signer || !envelope.signature) {
      return false;
    }
    if (this.trustManager?.isExcluded(signer)) {
      return false;
    }
    const core = {
      messageId: envelope.messageId,
      senderId: envelope.senderId,
      recipientId: envelope.recipientId,
      hopPath: envelope.hopPath,
      ttl: envelope.ttl,
      timestamp: envelope.timestamp,
      payloadHash: this.hashPayload(envelope.payload),
      payloadSize: envelope.payloadSize,
    };
    return verifyObjectWithDID(core, envelope.signature, signer);
  }

  /**
   * Process an incoming MeshRoutingEnvelope.
   */
  async receiveEnvelope(
    envelope: MeshRoutingEnvelope,
    nowMs: number = Date.now()
  ): Promise<'delivered' | 'forwarded' | 'dropped'> {
    if (!this.validateEnvelope(envelope, nowMs)) {
      return 'dropped';
    }

    while (this.seenMessageIds.size >= this.maxReplayCacheEntries) {
      this.seenMessageIds.delete(this.seenMessageIds.keys().next().value!);
    }
    this.seenMessageIds.set(envelope.messageId, nowMs + this.replayWindowMs);

    // Unwrap our onion layer & verify sender authentication + recipient binding on final layer
    const unwrapped = unwrapOnionLayer(
      envelope.payload,
      {
        publicKey: this.identity.boxPublicKey,
        secretKey: this.identity.boxSecretKey,
      },
      this.identity.did
    );

    if (!unwrapped) {
      return 'dropped';
    }

    if (unwrapped.isFinal) {
      if (envelope.recipientId !== 'onion-sealed' && !this.isLocalRecipient(envelope.recipientId)) {
        return 'dropped';
      }
      this.deliveredCount += 1;
      await this.callbacks.onLocalDelivery(
        unwrapped.messageId ?? envelope.messageId,
        unwrapped.senderDID,
        unwrapped.payload,
        unwrapped.reversePath
      );
      return 'delivered';
    }

    // Intermediate hop: decrement TTL, enforce LoadManager & TrustScoreManager policies
    const nextTtl = envelope.ttl - 1;
    if (nextTtl <= 0) {
      return 'dropped';
    }
    if (this.trustManager?.isExcluded(unwrapped.nextHop)) {
      return 'dropped';
    }
    if (this.loadManager) {
      const check = this.loadManager.canForward(unwrapped.nextPayload.length, nowMs);
      if (!check.allowed) {
        return 'dropped';
      }
      this.loadManager.recordForward(unwrapped.nextPayload.length, nowMs);
    }

    // Forward with fresh per-hop messageId & sealed metadata so hops cannot correlate traffic or read path/recipient
    const nextEnvelope = this.signEnvelope({
      messageId: `hop-${globalThis.crypto.randomUUID()}`,
      senderId: 'onion-sealed',
      recipientId: 'onion-sealed',
      hopPath: [],
      ttl: nextTtl,
      timestamp: new Date(nowMs).toISOString(),
      payload: unwrapped.nextPayload,
      payloadSize: unwrapped.nextPayload.length,
    });

    await this.callbacks.forwardEnvelope(unwrapped.nextHop, nextEnvelope);
    this.forwardedCount += 1;
    return 'forwarded';
  }

  getStats(): { forwarded: number; delivered: number } {
    return { forwarded: this.forwardedCount, delivered: this.deliveredCount };
  }

  recordExternalConfirmation(messageId: string): void {
    this.callbacks.onDeliveryConfirmed?.(messageId);
  }

  private pruneReplayCache(nowMs: number): void {
    for (const [id, exp] of this.seenMessageIds.entries()) {
      if (nowMs >= exp) {
        this.seenMessageIds.delete(id);
      }
    }
  }
}
