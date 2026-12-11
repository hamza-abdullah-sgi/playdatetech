/**
 * PlayDateTech Relay Contribution Layer — Circuit Relay v2 Server
 *
 * Manages relay limits (maxConnections, maxReservations, durationLimit, dataLimit,
 * reservationTtlMs), supports Ed25519 + DID Proof-of-Work authenticated reservations,
 * and announces the relay to the Kademlia DHT anchored to the operator's DID.
 */

import { signObject, verifyObjectWithDID } from '../primitives/encryption.js';
import type { PlayDateIdentity } from '../primitives/identity.js';
import {
  PROOF_OF_WORK_DIFFICULTY,
  verifyDIDRegistration,
  type DIDRegistration,
} from '../mesh/security/sybilDefense.js';

export const PLAYDATE_RELAY_NAMESPACE = '/playdate/relay/1.0.0';

export interface RelayServerLimits {
  maxConnections: number;
  maxReservations: number;
  durationLimit: number; // ms
  dataLimit: number; // bytes per relayed connection
}

export const DEFAULT_RELAY_LIMITS: RelayServerLimits = {
  maxConnections: 50,
  maxReservations: 25,
  durationLimit: 120_000, // 2 minutes
  dataLimit: 32_768, // 32 KB
};

export interface RelayDHTAdapter {
  provide(namespace: string, record: RelayAnnouncement): Promise<void>;
  findProviders(namespace: string, options?: { timeout?: number }): Promise<RelayAnnouncement[]>;
}

export interface RelayAnnouncement {
  operatorDID: string;
  multiaddr: string;
  namespace: string;
  limits: RelayServerLimits;
  announcedAt: string;
  latencyMs?: number;
  signature?: string;
}

export function signRelayAnnouncement(
  operator: PlayDateIdentity,
  announcement: Omit<RelayAnnouncement, 'signature'>
): RelayAnnouncement {
  const { latencyMs: _l, ...core } = announcement;
  return {
    ...announcement,
    signature: signObject(core, operator.edSecretKey),
  };
}

export function verifyRelayAnnouncement(announcement: RelayAnnouncement): boolean {
  if (!announcement || !announcement.signature) return false;
  const { signature, latencyMs: _l, ...core } = announcement;
  return verifyObjectWithDID(core, signature, announcement.operatorDID);
}

export interface ActiveRelayedSession {
  sessionId: string;
  sourcePeerId: string;
  destPeerId: string;
  startedAt: number;
  bytesRelayed: number;
}

export interface RelayReservationRequest {
  peerDID: string;
  relayDID: string;
  powRegistration: DIDRegistration;
  timestamp: string;
  signature: string;
}

export interface RelayServerOptions {
  requireSignedReservations?: boolean;
  powDifficulty?: number;
  reservationTtlMs?: number;
}

export async function createRelayReservation(
  peer: PlayDateIdentity,
  relayDID: string,
  powRegistration: DIDRegistration,
  nowMs: number = Date.now()
): Promise<RelayReservationRequest> {
  const unsigned = {
    peerDID: peer.did,
    relayDID,
    powRegistration,
    timestamp: new Date(nowMs).toISOString(),
  };
  return {
    ...unsigned,
    signature: signObject(unsigned, peer.edSecretKey),
  };
}

export async function verifyRelayReservation(
  request: RelayReservationRequest,
  expectedRelayDID: string,
  powDifficulty: number = PROOF_OF_WORK_DIFFICULTY,
  maxAgeMs: number = 120_000,
  nowMs: number = Date.now()
): Promise<boolean> {
  if (!request || request.relayDID !== expectedRelayDID) return false;
  if (request.powRegistration?.did !== request.peerDID) return false;

  const ts = new Date(request.timestamp).getTime();
  if (Number.isNaN(ts) || nowMs - ts > maxAgeMs || ts - nowMs > 60_000) {
    return false;
  }

  const { signature, ...unsigned } = request;
  if (!verifyObjectWithDID(unsigned, signature, request.peerDID)) {
    return false;
  }

  return verifyDIDRegistration(request.powRegistration, powDifficulty);
}

export class RelayServer {
  private operatorDID: string;
  private operatorIdentity?: PlayDateIdentity;
  private multiaddr: string;
  private limits: RelayServerLimits;
  private dht: RelayDHTAdapter;
  private running = false;
  private sessions = new Map<string, ActiveRelayedSession>();
  private reservations = new Map<string, number>(); // peerId -> expiresAtMs
  private requireSignedReservations: boolean;
  private powDifficulty: number;
  private reservationTtlMs: number;

  constructor(
    operatorDIDOrIdentity: string | PlayDateIdentity,
    multiaddr: string,
    dht: RelayDHTAdapter,
    limits: Partial<RelayServerLimits> = {},
    options: RelayServerOptions = {}
  ) {
    if (typeof operatorDIDOrIdentity === 'string') {
      this.operatorDID = operatorDIDOrIdentity;
    } else {
      this.operatorIdentity = operatorDIDOrIdentity;
      this.operatorDID = operatorDIDOrIdentity.did;
    }
    this.multiaddr = multiaddr;
    this.dht = dht;
    this.limits = { ...DEFAULT_RELAY_LIMITS, ...limits };
    this.reservationTtlMs = options.reservationTtlMs ?? this.limits.durationLimit;
    this.requireSignedReservations = options.requireSignedReservations ?? false;
    this.powDifficulty = options.powDifficulty ?? PROOF_OF_WORK_DIFFICULTY;
  }

  async start(): Promise<void> {
    if (this.running) return;
    this.running = true;
    await this.announceToDHT();
  }

  async stop(): Promise<void> {
    this.running = false;
    this.sessions.clear();
    this.reservations.clear();
  }

  isRunning(): boolean {
    return this.running;
  }

  getLimits(): RelayServerLimits {
    return { ...this.limits };
  }

  async announceToDHT(): Promise<RelayAnnouncement> {
    const base: Omit<RelayAnnouncement, 'signature'> = {
      operatorDID: this.operatorDID,
      multiaddr: this.multiaddr,
      namespace: PLAYDATE_RELAY_NAMESPACE,
      limits: this.getLimits(),
      announcedAt: new Date().toISOString(),
    };
    const record: RelayAnnouncement = this.operatorIdentity
      ? signRelayAnnouncement(this.operatorIdentity, base)
      : base;
    await this.dht.provide(PLAYDATE_RELAY_NAMESPACE, record);
    return record;
  }

  private getReservationTtlMs(): number {
    return this.reservationTtlMs;
  }

  private pruneExpiredReservations(nowMs: number): void {
    for (const [peerId, expiresAt] of this.reservations.entries()) {
      if (nowMs >= expiresAt) {
        this.reservations.delete(peerId);
      }
    }
  }

  getActiveReservationCount(nowMs: number = Date.now()): number {
    this.pruneExpiredReservations(nowMs);
    return this.reservations.size;
  }

  reserve(
    peerId: string,
    nowMs: number = Date.now()
  ): { accepted: boolean; expiresAt?: number; reason?: string } {
    if (!this.running) return { accepted: false, reason: 'Relay server not running' };
    if (this.requireSignedReservations) {
      return { accepted: false, reason: 'Signed PoW-backed reservation required' };
    }
    this.pruneExpiredReservations(nowMs);
    if (!this.reservations.has(peerId) && this.reservations.size >= this.limits.maxReservations) {
      return { accepted: false, reason: 'Max reservations reached' };
    }
    const expiresAt = nowMs + this.getReservationTtlMs();
    this.reservations.set(peerId, expiresAt);
    return { accepted: true, expiresAt };
  }

  async reserveWithProof(
    request: RelayReservationRequest,
    nowMs: number = Date.now()
  ): Promise<{ accepted: boolean; expiresAt?: number; reason?: string }> {
    if (!this.running) return { accepted: false, reason: 'Relay server not running' };
    const ttlMs = this.getReservationTtlMs();
    const valid = await verifyRelayReservation(
      request,
      this.operatorDID,
      this.powDifficulty,
      ttlMs,
      nowMs
    );
    if (!valid) {
      return { accepted: false, reason: 'Invalid reservation signature or PoW proof' };
    }
    this.pruneExpiredReservations(nowMs);
    if (!this.reservations.has(request.peerDID) && this.reservations.size >= this.limits.maxReservations) {
      return { accepted: false, reason: 'Max reservations reached' };
    }
    const expiresAt = nowMs + ttlMs;
    this.reservations.set(request.peerDID, expiresAt);
    return { accepted: true, expiresAt };
  }

  acceptConnection(
    sourcePeerId: string,
    destPeerId: string,
    nowMs: number = Date.now()
  ): { accepted: boolean; sessionId?: string; reason?: string } {
    if (!this.running) return { accepted: false, reason: 'Relay server not running' };
    this.pruneExpiredSessions(nowMs);
    this.pruneExpiredReservations(nowMs);

    if (
      this.requireSignedReservations &&
      !this.reservations.has(sourcePeerId) &&
      !this.reservations.has(destPeerId)
    ) {
      return { accepted: false, reason: 'Active signed reservation required' };
    }

    if (this.sessions.size >= this.limits.maxConnections) {
      return { accepted: false, reason: 'Max connections reached' };
    }

    const sessionId = `${sourcePeerId}->${destPeerId}:${nowMs}:${globalThis.crypto.randomUUID().slice(0, 8)}`;
    this.sessions.set(sessionId, {
      sessionId,
      sourcePeerId,
      destPeerId,
      startedAt: nowMs,
      bytesRelayed: 0,
    });
    return { accepted: true, sessionId };
  }

  recordDataTransfer(
    sessionId: string,
    bytes: number,
    nowMs: number = Date.now()
  ): { allowed: boolean; reason?: string } {
    if (!Number.isFinite(bytes) || bytes < 0) {
      return { allowed: false, reason: 'Invalid negative or non-finite transfer byte count' };
    }
    const session = this.sessions.get(sessionId);
    if (!session) return { allowed: false, reason: 'Unknown session' };

    if (nowMs - session.startedAt > this.limits.durationLimit) {
      this.sessions.delete(sessionId);
      return { allowed: false, reason: 'Duration limit exceeded' };
    }

    if (session.bytesRelayed + bytes > this.limits.dataLimit) {
      this.sessions.delete(sessionId);
      return { allowed: false, reason: 'Data limit exceeded' };
    }

    session.bytesRelayed += bytes;
    return { allowed: true };
  }

  closeSession(sessionId: string): void {
    this.sessions.delete(sessionId);
  }

  getActiveSessionCount(): number {
    return this.sessions.size;
  }

  private pruneExpiredSessions(nowMs: number): void {
    for (const [id, session] of this.sessions.entries()) {
      if (nowMs - session.startedAt > this.limits.durationLimit) {
        this.sessions.delete(id);
      }
    }
  }
}
