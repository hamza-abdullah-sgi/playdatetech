/**
 * PlayDateTech — Decentralized Pub/Sub Topic Overlay (/playdate/pubsub/1.0.0)
 *
 * Supports DID-signed topic broadcasts across mesh peers with 60-second
 * `messageId` deduplication and bounded hop forwarding.
 */

import naclUtil from 'tweetnacl-util';
import { signObject, verifyObjectWithDID } from '../primitives/encryption.js';
import type { PlayDateIdentity } from '../primitives/identity.js';

const { decodeBase64, encodeBase64 } = naclUtil;

export const PUBSUB_PROTOCOL_ID = '/playdate/pubsub/1.0.0';
export const MAX_PUBSUB_TTL = 10;
const MAX_PUBSUB_SEEN = 10_000;

export interface PubSubMessage {
  messageId: string;
  topic: string;
  publisherDID: string;
  payloadBase64: string;
  ttl: number;
  timestamp: string;
  signature: string;
}

export type PubSubHandler = (payload: Uint8Array, msg: PubSubMessage) => void;

export interface PubSubForwarder {
  getPeers(): string[];
  forwardPubSub(peerDID: string, msg: PubSubMessage): Promise<void>;
}

export class TopicMesh {
  private identity: PlayDateIdentity;
  private forwarder?: PubSubForwarder;
  private subscriptions = new Map<string, PubSubHandler[]>();
  private seenMessageIds = new Map<string, number>();
  private replayWindowMs: number;

  constructor(
    identity: PlayDateIdentity,
    forwarder?: PubSubForwarder,
    replayWindowMs: number = 60_000
  ) {
    this.identity = identity;
    this.forwarder = forwarder;
    this.replayWindowMs = replayWindowMs;
  }

  subscribe(topic: string, handler: PubSubHandler): () => void {
    const clean = topic.trim();
    const list = this.subscriptions.get(clean) ?? [];
    list.push(handler);
    this.subscriptions.set(clean, list);
    return () => {
      const current = this.subscriptions.get(clean) ?? [];
      this.subscriptions.set(
        clean,
        current.filter((h) => h !== handler)
      );
    };
  }

  getSubscribedTopics(): string[] {
    return Array.from(this.subscriptions.entries())
      .filter(([, handlers]) => handlers.length > 0)
      .map(([topic]) => topic);
  }

  /**
   * Publish a DID-signed message to `topic` and broadcast to directly connected peers.
   */
  async publish(
    topic: string,
    payload: Uint8Array,
    options: { ttl?: number; nowMs?: number } = {}
  ): Promise<PubSubMessage> {
    const cleanTopic = topic.trim();
    const ttl = Math.min(MAX_PUBSUB_TTL, Math.max(1, options.ttl ?? 5));
    const nowMs = options.nowMs ?? Date.now();
    const unsigned = {
      messageId: `ps-${globalThis.crypto.randomUUID()}`,
      topic: cleanTopic,
      publisherDID: this.identity.did,
      payloadBase64: encodeBase64(payload),
      timestamp: new Date(nowMs).toISOString(),
    };
    const msg: PubSubMessage = {
      ...unsigned,
      ttl,
      signature: signObject(unsigned, this.identity.edSecretKey),
    };

    this.trackSeen(msg.messageId, nowMs + this.replayWindowMs);
    this.deliverLocally(msg, payload);
    await this.gossipToPeers(msg);
    return msg;
  }

  /**
   * Verify signature, bounded TTL, freshness, deduplicate, deliver locally if subscribed, and forward while ttl > 1.
   */
  async receive(
    msg: PubSubMessage,
    fromPeerDID?: string,
    nowMs: number = Date.now()
  ): Promise<'accepted' | 'dropped'> {
    this.pruneSeen(nowMs);
    if (
      !msg.messageId ||
      !Number.isInteger(msg.ttl) ||
      msg.ttl <= 0 ||
      msg.ttl > MAX_PUBSUB_TTL ||
      this.seenMessageIds.has(msg.messageId)
    ) {
      return 'dropped';
    }

    const ts = new Date(msg.timestamp).getTime();
    if (Number.isNaN(ts) || nowMs - ts > this.replayWindowMs || ts - nowMs > 300_000) {
      return 'dropped';
    }

    const { signature, ttl: _, ...unsigned } = msg;
    if (!verifyObjectWithDID(unsigned, signature, msg.publisherDID)) {
      return 'dropped';
    }

    let payload: Uint8Array;
    try {
      payload = decodeBase64(msg.payloadBase64);
    } catch {
      return 'dropped';
    }

    this.trackSeen(msg.messageId, nowMs + this.replayWindowMs);
    this.deliverLocally(msg, payload);

    if (msg.ttl > 1) {
      await this.gossipToPeers({ ...msg, ttl: msg.ttl - 1 }, fromPeerDID);
    }
    return 'accepted';
  }

  private trackSeen(id: string, expiresAt: number): void {
    while (this.seenMessageIds.size >= MAX_PUBSUB_SEEN) {
      this.seenMessageIds.delete(this.seenMessageIds.keys().next().value!);
    }
    this.seenMessageIds.set(id, expiresAt);
  }

  private deliverLocally(msg: PubSubMessage, payload: Uint8Array): void {
    const handlers = this.subscriptions.get(msg.topic);
    if (!handlers) return;
    for (const h of handlers) {
      h(payload, msg);
    }
  }

  private async gossipToPeers(msg: PubSubMessage, excludeDID?: string): Promise<void> {
    if (!this.forwarder) return;
    for (const peerDID of this.forwarder.getPeers()) {
      if (peerDID === excludeDID) continue;
      try {
        await this.forwarder.forwardPubSub(peerDID, msg);
      } catch {
        // Skip unreachable peer
      }
    }
  }

  private pruneSeen(nowMs: number): void {
    for (const [id, expiresAt] of this.seenMessageIds.entries()) {
      if (nowMs >= expiresAt) this.seenMessageIds.delete(id);
    }
  }
}
