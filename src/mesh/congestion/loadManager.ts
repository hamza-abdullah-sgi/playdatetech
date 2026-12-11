/**
 * PlayDateTech Full Mesh Layer 4 — Congestion Control & Backpressure (/playdate/congestion/1.0.0)
 *
 * Enforces per-device forwarding rate, bandwidth, and queue depth limits.
 * Emits signed BackpressureSignals when queue load reaches 80%.
 */

import { signObject, verifyObjectWithDID } from '../../primitives/encryption.js';
import type { PlayDateIdentity } from '../../primitives/identity.js';

export interface MeshLoadLimits {
  maxForwardPerSecond: number; // default 10
  maxForwardBandwidth: number; // bytes/sec, default 100KB
  maxQueueDepth: number; // default 50
  currentLoad: number; // 0-100
}

export interface BackpressureSignal {
  senderDID: string;
  loadLevel: number; // 0-100
  timestamp: string;
  signature: string;
}

export class LoadManager {
  private identity: PlayDateIdentity;
  private maxForwardPerSecond: number;
  private maxForwardBandwidth: number;
  private maxQueueDepth: number;
  private queueDepth = 0;
  private recentForwards: Array<{ ts: number; bytes: number }> = [];

  constructor(
    identity: PlayDateIdentity,
    limits: Partial<Omit<MeshLoadLimits, 'currentLoad'>> = {}
  ) {
    this.identity = identity;
    this.maxForwardPerSecond = Math.max(1, limits.maxForwardPerSecond ?? 10);
    this.maxForwardBandwidth = Math.max(1, limits.maxForwardBandwidth ?? 100 * 1024);
    this.maxQueueDepth = Math.max(1, limits.maxQueueDepth ?? 50);
  }

  canForward(messageBytes: number, nowMs: number = Date.now()): { allowed: boolean; reason?: string } {
    this.pruneWindow(nowMs);

    if (this.queueDepth >= this.maxQueueDepth) {
      return { allowed: false, reason: 'Queue depth limit reached' };
    }
    if (this.recentForwards.length >= this.maxForwardPerSecond) {
      return { allowed: false, reason: 'Forwarding rate limit reached' };
    }
    const usedBytes = this.recentForwards.reduce((sum, f) => sum + f.bytes, 0);
    if (usedBytes + messageBytes > this.maxForwardBandwidth) {
      return { allowed: false, reason: 'Forwarding bandwidth limit reached' };
    }
    return { allowed: true };
  }

  recordForward(messageBytes: number, nowMs: number = Date.now()): void {
    this.pruneWindow(nowMs);
    this.recentForwards.push({ ts: nowMs, bytes: messageBytes });
  }

  setQueueDepth(depth: number): void {
    this.queueDepth = Math.max(0, depth);
  }

  getCurrentLoad(nowMs: number = Date.now()): number {
    this.pruneWindow(nowMs);
    const queuePct = (this.queueDepth / this.maxQueueDepth) * 100;
    const ratePct = (this.recentForwards.length / this.maxForwardPerSecond) * 100;
    const bwPct =
      (this.recentForwards.reduce((s, f) => s + f.bytes, 0) / this.maxForwardBandwidth) * 100;
    return Math.min(100, Math.round(Math.max(queuePct, ratePct, bwPct)));
  }

  shouldSignalBackpressure(nowMs: number = Date.now()): boolean {
    return this.getCurrentLoad(nowMs) >= 80;
  }

  createBackpressureSignal(nowMs: number = Date.now()): BackpressureSignal {
    const unsigned = {
      senderDID: this.identity.did,
      loadLevel: this.getCurrentLoad(nowMs),
      timestamp: new Date(nowMs).toISOString(),
    };
    return {
      ...unsigned,
      signature: signObject(unsigned, this.identity.edSecretKey),
    };
  }

  static verifyBackpressureSignal(signal: BackpressureSignal): boolean {
    const { signature, ...unsigned } = signal;
    return verifyObjectWithDID(unsigned, signature, signal.senderDID);
  }

  getLimits(nowMs: number = Date.now()): MeshLoadLimits {
    return {
      maxForwardPerSecond: this.maxForwardPerSecond,
      maxForwardBandwidth: this.maxForwardBandwidth,
      maxQueueDepth: this.maxQueueDepth,
      currentLoad: this.getCurrentLoad(nowMs),
    };
  }

  private pruneWindow(nowMs: number): void {
    this.recentForwards = this.recentForwards.filter((f) => nowMs - f.ts < 1000);
  }
}
