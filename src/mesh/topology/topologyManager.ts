/**
 * PlayDateTech Full Mesh Layer 3 — Topology Management (/playdate/topology/1.0.0)
 *
 * Maintains a weighted local topology graph updated from:
 * - Direct observation (connect/disconnect)
 * - Fresh, monotonic, Ed25519-signed NeighborhoodAnnouncements
 * - Passive receipt
 * Ages nodes: >10 min unreachable, >60 min evicted (including scrubbing inbound edges).
 */

import { verifyObjectWithDID } from '../../primitives/encryption.js';

export type LinkTransportType = 'webrtc' | 'wifi-direct' | 'bluetooth' | 'lora';

export interface NeighborRecord {
  did: string;
  signalStrength: number; // 0-100 (higher is better)
  latency: number; // ms
  transport: LinkTransportType;
  loadLevel?: number; // 0-100
}

export interface NeighborhoodAnnouncement {
  deviceDID: string;
  multiaddr: string;
  neighbors: NeighborRecord[];
  loadLevel?: number; // 0-100
  timestamp: string;
  signature: string;
}

export interface DeviceNode {
  did: string;
  multiaddr: string;
  lastSeen: number;
  reachable: boolean;
  loadLevel: number;
}

export interface EdgeRecord {
  targetDID: string;
  signalStrength: number;
  latency: number;
  transport: LinkTransportType;
}

const UNREACHABLE_AFTER_MS = 10 * 60 * 1000; // 10 minutes
const EVICT_AFTER_MS = 60 * 60 * 1000; // 60 minutes
const MAX_FUTURE_SKEW_MS = 300_000; // 5 minutes
const DEFAULT_MAX_PATHS = 64;

export class TopologyManager {
  private nodes = new Map<string, DeviceNode>();
  private edges = new Map<string, EdgeRecord[]>();
  private lastAnnouncementTs = new Map<string, number>();
  private updatedAt: number = Date.now();

  processAnnouncement(announcement: NeighborhoodAnnouncement, nowMs: number = Date.now()): boolean {
    const { signature, ...unsigned } = announcement;
    if (!verifyObjectWithDID(unsigned, signature, announcement.deviceDID)) {
      return false;
    }

    // Enforce timestamp validity, freshness, and monotonicity to block stale topology replay
    const annTs = new Date(announcement.timestamp).getTime();
    if (Number.isNaN(annTs) || annTs - nowMs > MAX_FUTURE_SKEW_MS || nowMs - annTs > EVICT_AFTER_MS) {
      return false;
    }
    const prevTs = this.lastAnnouncementTs.get(announcement.deviceDID);
    if (prevTs !== undefined && annTs < prevTs) {
      return false;
    }
    this.lastAnnouncementTs.set(announcement.deviceDID, annTs);

    this.nodes.set(announcement.deviceDID, {
      did: announcement.deviceDID,
      multiaddr: announcement.multiaddr,
      lastSeen: nowMs,
      reachable: true,
      loadLevel: announcement.loadLevel ?? 0,
    });

    const nodeEdges: EdgeRecord[] = announcement.neighbors.map((n) => ({
      targetDID: n.did,
      signalStrength: n.signalStrength,
      latency: n.latency,
      transport: n.transport,
    }));
    this.edges.set(announcement.deviceDID, nodeEdges);

    for (const n of announcement.neighbors) {
      if (!this.nodes.has(n.did)) {
        this.nodes.set(n.did, {
          did: n.did,
          multiaddr: '',
          lastSeen: nowMs,
          reachable: true,
          loadLevel: n.loadLevel ?? 0,
        });
      }
    }

    this.updatedAt = nowMs;
    return true;
  }

  recordDirectObservation(
    localDID: string,
    neighborDID: string,
    edge: Omit<EdgeRecord, 'targetDID'>,
    nowMs: number = Date.now()
  ): void {
    const existing = this.edges.get(localDID) ?? [];
    const filtered = existing.filter((e) => e.targetDID !== neighborDID);
    filtered.push({ targetDID: neighborDID, ...edge });
    this.edges.set(localDID, filtered);

    const node = this.nodes.get(neighborDID);
    this.nodes.set(neighborDID, {
      did: neighborDID,
      multiaddr: node?.multiaddr ?? '',
      lastSeen: nowMs,
      reachable: true,
      loadLevel: node?.loadLevel ?? 0,
    });
    this.updatedAt = nowMs;
  }

  pruneStaleNodes(nowMs: number = Date.now()): { markedUnreachable: string[]; removed: string[] } {
    const markedUnreachable: string[] = [];
    const removed: string[] = [];
    const removedSet = new Set<string>();

    for (const [did, node] of this.nodes.entries()) {
      const age = nowMs - node.lastSeen;
      if (age >= EVICT_AFTER_MS) {
        this.nodes.delete(did);
        this.edges.delete(did);
        this.lastAnnouncementTs.delete(did);
        removed.push(did);
        removedSet.add(did);
      } else if (age >= UNREACHABLE_AFTER_MS && node.reachable) {
        node.reachable = false;
        markedUnreachable.push(did);
      }
    }

    // Scrub inbound edges pointing to evicted nodes so evicted nodes cannot linger as ghost hops
    if (removedSet.size > 0) {
      for (const [owner, edgeList] of this.edges.entries()) {
        const cleaned = edgeList.filter((e) => !removedSet.has(e.targetDID));
        if (cleaned.length !== edgeList.length) {
          this.edges.set(owner, cleaned);
        }
      }
    }

    return { markedUnreachable, removed };
  }

  /**
   * Compute shortest simple paths from `sourceDID` to `targetDID` up to `maxHops`
   * using breadth-first exploration bounded by `maxPaths` to prevent O(d^h) DFS DoS.
   */
  findAllPaths(
    sourceDID: string,
    targetDID: string,
    maxHops: number = 7,
    maxPaths: number = DEFAULT_MAX_PATHS
  ): string[][] {
    const results: string[][] = [];
    const queue: string[][] = [[sourceDID]];
    let head = 0;

    while (head < queue.length && results.length < maxPaths) {
      const path = queue[head++];
      const current = path[path.length - 1];
      if (path.length - 1 >= maxHops) continue;

      const neighbors = this.edges.get(current) ?? [];
      for (const edge of neighbors) {
        const node = this.nodes.get(edge.targetDID);
        if (node && !node.reachable) continue;
        if (path.includes(edge.targetDID)) continue;

        const nextPath = [...path, edge.targetDID];
        if (edge.targetDID === targetDID) {
          results.push(nextPath.slice(1)); // exclude sourceDID
          if (results.length >= maxPaths) break;
        } else if (nextPath.length - 1 < maxHops) {
          queue.push(nextPath);
        }
      }
    }

    return results;
  }

  getNode(did: string): DeviceNode | undefined {
    return this.nodes.get(did);
  }

  getEdges(did: string): EdgeRecord[] {
    return this.edges.get(did) ?? [];
  }

  getSnapshot() {
    return {
      nodes: new Map(this.nodes),
      edges: new Map(this.edges),
      updated: new Date(this.updatedAt).toISOString(),
    };
  }

  exportState(): { nodes: DeviceNode[]; edges: Array<[string, EdgeRecord[]]>; updatedAt: number } {
    return {
      nodes: Array.from(this.nodes.values()).map((n) => ({ ...n })),
      edges: Array.from(this.edges.entries()).map(([k, v]) => [k, v.map((e) => ({ ...e }))]),
      updatedAt: this.updatedAt,
    };
  }

  importState(state: { nodes: DeviceNode[]; edges: Array<[string, EdgeRecord[]]>; updatedAt: number }): void {
    this.nodes.clear();
    this.edges.clear();
    this.lastAnnouncementTs.clear();
    for (const n of state.nodes) {
      this.nodes.set(n.did, { ...n });
    }
    for (const [k, v] of state.edges) {
      this.edges.set(k, v.map((e) => ({ ...e })));
    }
    this.updatedAt = state.updatedAt;
  }
}
