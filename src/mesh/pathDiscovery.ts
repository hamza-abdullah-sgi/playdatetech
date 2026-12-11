/**
 * PlayDateTech Multi-Hop Mesh Relay — Path Discovery Protocol
 *
 * Controlled flood with bounded TTL (default 7), timestamp freshness enforcement,
 * loop prevention via `pathSoFar` + bounded 60s `requestId` cache, hop-by-hop
 * reverse-routed discovery responses (works across arbitrary 4+ hop real TCP/radio
 * chains), 5-minute path cache, and shortest-hop / lowest-latency selection.
 */

import { signObject, verifyObjectWithDID } from '../primitives/encryption.js';
import { isValidDID, type PlayDateIdentity } from '../primitives/identity.js';
import type { TrustScoreManager } from './security/trustScoreManager.js';
import type {
  CachedPath,
  PathDiscoveryRequest,
  PathDiscoveryResponse,
} from './types.js';

export interface PathDiscoveryTransport {
  getDirectNeighbors(): Array<{ did: string; latencyMs: number }>;
  sendDiscoveryRequest(neighborDID: string, request: PathDiscoveryRequest): Promise<void>;
  sendDiscoveryResponse(nextHopOrSeekerDID: string, response: PathDiscoveryResponse): Promise<void>;
}

export interface PathDiscoveryOptions {
  defaultTtl?: number;
  pathCacheTtlMs?: number;
  requestCacheTtlMs?: number;
  discoveryTimeoutMs?: number;
  maxSeenRequests?: number;
  trustManager?: TrustScoreManager;
  isPeerAllowed?: (did: string) => boolean;
}

const MAX_ALLOWED_TTL = 7;
const MAX_FUTURE_SKEW_MS = 300_000;

export class PathDiscovery {
  private identity: PlayDateIdentity;
  private transport: PathDiscoveryTransport;
  private defaultTtl: number;
  private pathCacheTtlMs: number;
  private requestCacheTtlMs: number;
  private discoveryTimeoutMs: number;
  private maxSeenRequests: number;
  private trustManager?: TrustScoreManager;
  private isPeerAllowed?: (did: string) => boolean;

  private routingTable = new Map<string, CachedPath>();
  private seenRequests = new Map<string, number>(); // requestId -> expiresAt
  private seenResponses = new Map<string, number>(); // requestId:responder -> expiresAt
  private pendingTargets = new Map<string, string>(); // requestId -> targetDID
  private pendingResponses = new Map<string, PathDiscoveryResponse[]>();

  constructor(
    identity: PlayDateIdentity,
    transport: PathDiscoveryTransport,
    options: PathDiscoveryOptions = {}
  ) {
    this.identity = identity;
    this.transport = transport;
    this.defaultTtl = Math.min(MAX_ALLOWED_TTL, Math.max(1, options.defaultTtl ?? MAX_ALLOWED_TTL));
    this.pathCacheTtlMs = options.pathCacheTtlMs ?? 5 * 60 * 1000; // 5 minutes
    this.requestCacheTtlMs = options.requestCacheTtlMs ?? 60 * 1000; // 60 seconds
    this.discoveryTimeoutMs = options.discoveryTimeoutMs ?? 150;
    this.maxSeenRequests = options.maxSeenRequests ?? 10_000;
    this.trustManager = options.trustManager;
    this.isPeerAllowed = options.isPeerAllowed;
  }

  setPolicies(policies: { trustManager?: TrustScoreManager; isPeerAllowed?: (did: string) => boolean }): void {
    if (policies.trustManager !== undefined) this.trustManager = policies.trustManager;
    if (policies.isPeerAllowed !== undefined) this.isPeerAllowed = policies.isPeerAllowed;
  }

  private isAllowed(did: string): boolean {
    if (this.trustManager?.isExcluded(did)) return false;
    if (this.isPeerAllowed && !this.isPeerAllowed(did)) return false;
    return true;
  }

  getCachedPath(targetDID: string, nowMs: number = Date.now()): string[] | null {
    const cached = this.routingTable.get(targetDID);
    if (!cached) return null;
    if (nowMs >= cached.expiresAt) {
      this.routingTable.delete(targetDID);
      return null;
    }
    return [...cached.path];
  }

  invalidatePath(targetDID: string): void {
    this.routingTable.delete(targetDID);
  }

  getRoutingTable(): Map<string, CachedPath> {
    return new Map(this.routingTable);
  }

  private trackSeen(map: Map<string, number>, key: string, expiresAt: number): void {
    while (map.size >= this.maxSeenRequests) {
      map.delete(map.keys().next().value!);
    }
    map.set(key, expiresAt);
  }

  /**
   * Handle an incoming PathDiscoveryRequest with freshness, bounded TTL, and signature checks.
   */
  async receiveDiscoveryRequest(
    request: PathDiscoveryRequest,
    nowMs: number = Date.now()
  ): Promise<void> {
    this.pruneSeenMaps(nowMs);

    if (!this.verifyRequestCoreSignature(request)) {
      return;
    }

    // Enforce timestamp freshness aligned with request replay window
    const ts = new Date(request.timestamp).getTime();
    if (Number.isNaN(ts) || nowMs - ts > this.requestCacheTtlMs || ts - nowMs > MAX_FUTURE_SKEW_MS) {
      return;
    }

    // Enforce strict TTL & pathSoFar bounds (prevents TTL amplification & malformed paths)
    const maxTtl = Math.min(MAX_ALLOWED_TTL, request.maxTtl ?? MAX_ALLOWED_TTL);
    if (
      !Number.isInteger(request.ttl) ||
      request.ttl <= 0 ||
      request.ttl > maxTtl ||
      !Array.isArray(request.pathSoFar) ||
      request.pathSoFar.length === 0 ||
      request.pathSoFar[0] !== request.seekerDID ||
      request.pathSoFar.length > maxTtl + 1
    ) {
      return;
    }

    if (this.seenRequests.has(request.requestId)) {
      return;
    }
    this.trackSeen(this.seenRequests, request.requestId, nowMs + this.requestCacheTtlMs);

    if (request.pathSoFar.includes(this.identity.did)) {
      return;
    }

    const neighbors = this.transport.getDirectNeighbors().filter((n) => this.isAllowed(n.did));
    const directTarget = neighbors.find((n) => n.did === request.targetDID);

    if (directTarget) {
      const fullPath = [...request.pathSoFar, this.identity.did, request.targetDID];
      const reversePath = [...request.pathSoFar].reverse();
      const unsignedCore = {
        requestId: request.requestId,
        path: fullPath,
        latency: directTarget.latencyMs + request.pathSoFar.length * 10,
        responderDID: this.identity.did,
      };
      const response: PathDiscoveryResponse = {
        ...unsignedCore,
        reversePath,
        signature: signObject(unsignedCore, this.identity.edSecretKey),
      };
      const nextReverseHop = reversePath[0];
      await this.transport.sendDiscoveryResponse(nextReverseHop, response);
      return;
    }

    const hopsTaken = request.pathSoFar.length;
    const boundedTtl = Math.min(request.ttl, maxTtl - (hopsTaken - 1));
    if (boundedTtl <= 1) {
      return;
    }

    const forwarded: PathDiscoveryRequest = {
      ...request,
      pathSoFar: [...request.pathSoFar, this.identity.did],
      ttl: boundedTtl - 1,
    };

    const nextNeighbors = neighbors.filter((n) => !forwarded.pathSoFar.includes(n.did));
    await Promise.all(
      nextNeighbors.map((n) => this.transport.sendDiscoveryRequest(n.did, forwarded).catch(() => {}))
    );
  }

  /**
   * Create a properly signed discovery request (signing immutable fields including maxTtl).
   */
  createSignedRequest(targetDID: string, nowMs: number = Date.now()): PathDiscoveryRequest {
    const requestId = `req-${globalThis.crypto.randomUUID()}`;
    const timestamp = new Date(nowMs).toISOString();
    const core = {
      requestId,
      seekerDID: this.identity.did,
      targetDID,
      maxTtl: this.defaultTtl,
      timestamp,
    };
    return {
      ...core,
      pathSoFar: [this.identity.did],
      ttl: this.defaultTtl,
      signature: signObject(core, this.identity.edSecretKey),
    };
  }

  verifyRequestCoreSignature(request: PathDiscoveryRequest): boolean {
    if (!request || !isValidDID(request.seekerDID) || !isValidDID(request.targetDID)) {
      return false;
    }
    const coreWithMax = {
      requestId: request.requestId,
      seekerDID: request.seekerDID,
      targetDID: request.targetDID,
      ...(request.maxTtl !== undefined ? { maxTtl: request.maxTtl } : {}),
      timestamp: request.timestamp,
    };
    if (verifyObjectWithDID(coreWithMax, request.signature, request.seekerDID)) {
      return true;
    }
    const legacyCore = {
      requestId: request.requestId,
      seekerDID: request.seekerDID,
      targetDID: request.targetDID,
      timestamp: request.timestamp,
    };
    return verifyObjectWithDID(legacyCore, request.signature, request.seekerDID);
  }

  private verifyResponseSignature(response: PathDiscoveryResponse): boolean {
    if (
      !response ||
      !isValidDID(response.responderDID) ||
      !Array.isArray(response.path) ||
      response.path.length < 2 ||
      !Number.isFinite(response.latency) ||
      response.latency < 0
    ) {
      return false;
    }
    const core = {
      requestId: response.requestId,
      path: response.path,
      latency: response.latency,
      responderDID: response.responderDID,
    };
    return verifyObjectWithDID(core, response.signature, response.responderDID);
  }

  /**
   * Handle an incoming PathDiscoveryResponse: accept if we are the seeker, or reverse-forward
   * hop-by-hop along `reversePath` so multi-hop TCP/radio networks work beyond 3 nodes.
   */
  receiveDiscoveryResponse(response: PathDiscoveryResponse, nowMs: number = Date.now()): void {
    this.pruneSeenMaps(nowMs);
    if (!this.verifyResponseSignature(response)) {
      return;
    }

    const bucket = this.pendingResponses.get(response.requestId);
    if (bucket) {
      const expectedTarget = this.pendingTargets.get(response.requestId);
      const validEndpoints =
        response.path[0] === this.identity.did &&
        (!expectedTarget || response.path[response.path.length - 1] === expectedTarget) &&
        response.path[response.path.length - 2] === response.responderDID &&
        response.path.every((did) => isValidDID(did));
      if (validEndpoints) {
        bucket.push(response);
      }
      return;
    }

    // Intermediate hop: reverse-route response back toward seeker along reversePath
    if (response.reversePath && response.reversePath.length > 0) {
      const respKey = `${response.requestId}:${response.responderDID}`;
      if (this.seenResponses.has(respKey)) return;
      this.trackSeen(this.seenResponses, respKey, nowMs + this.requestCacheTtlMs);

      const remaining =
        response.reversePath[0] === this.identity.did
          ? response.reversePath.slice(1)
          : [...response.reversePath];
      if (remaining.length > 0 && this.isAllowed(remaining[0])) {
        const nextHop = remaining[0];
        void this.transport
          .sendDiscoveryResponse(nextHop, { ...response, reversePath: remaining })
          .catch(() => {});
      }
    }
  }

  /**
   * Discover shortest allowed path to `targetDID`.
   */
  async discoverPath(targetDID: string, nowMs: number = Date.now()): Promise<string[] | null> {
    if (targetDID === this.identity.did) return [];

    const cached = this.getCachedPath(targetDID, nowMs);
    if (cached && cached.every((d) => this.isAllowed(d))) return cached;

    const neighbors = this.transport.getDirectNeighbors().filter((n) => this.isAllowed(n.did));
    const direct = neighbors.find((n) => n.did === targetDID);
    if (direct) {
      const path = [targetDID];
      this.cachePath(targetDID, path, direct.latencyMs, nowMs);
      return path;
    }

    if (neighbors.length === 0) return null;

    const request = this.createSignedRequest(targetDID, nowMs);
    this.trackSeen(this.seenRequests, request.requestId, nowMs + this.requestCacheTtlMs);
    this.pendingTargets.set(request.requestId, targetDID);
    this.pendingResponses.set(request.requestId, []);

    await Promise.all(
      neighbors.map((n) => this.transport.sendDiscoveryRequest(n.did, request).catch(() => {}))
    );

    if (this.discoveryTimeoutMs > 0) {
      await new Promise((resolve) => setTimeout(resolve, this.discoveryTimeoutMs));
    }

    const rawResponses = this.pendingResponses.get(request.requestId) ?? [];
    this.pendingResponses.delete(request.requestId);
    this.pendingTargets.delete(request.requestId);

    const responses = rawResponses.filter((res) => {
      const hopPath = res.path[0] === this.identity.did ? res.path.slice(1) : res.path;
      return hopPath.length > 0 && hopPath.every((d) => this.isAllowed(d));
    });

    if (responses.length === 0) return null;

    responses.sort((a, b) => {
      if (a.path.length !== b.path.length) return a.path.length - b.path.length;
      return a.latency - b.latency;
    });

    const best = responses[0];
    const hopPath = best.path[0] === this.identity.did ? best.path.slice(1) : best.path;
    this.cachePath(targetDID, hopPath, best.latency, nowMs);
    return hopPath;
  }

  private cachePath(targetDID: string, path: string[], latency: number, nowMs: number): void {
    this.routingTable.set(targetDID, {
      path: [...path],
      latency,
      discoveredAt: nowMs,
      expiresAt: nowMs + this.pathCacheTtlMs,
    });
  }

  private pruneSeenMaps(nowMs: number): void {
    for (const [id, exp] of this.seenRequests.entries()) {
      if (nowMs >= exp) this.seenRequests.delete(id);
    }
    for (const [id, exp] of this.seenResponses.entries()) {
      if (nowMs >= exp) this.seenResponses.delete(id);
    }
  }
}
