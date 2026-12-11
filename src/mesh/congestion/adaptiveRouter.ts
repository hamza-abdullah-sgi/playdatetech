/**
 * PlayDateTech Full Mesh Layer 4 — Adaptive Router
 *
 * Selects optimal paths from TopologyManager while avoiding congested nodes
 * (fresh, monotonic backpressure signals) and untrusted/excluded nodes,
 * and computes exact node-disjoint eclipse resistance via Edmonds-Karp max-flow.
 */

import { TopologyManager } from '../topology/topologyManager.js';
import { LoadManager, type BackpressureSignal } from './loadManager.js';
import type { TrustScoreManager } from '../security/trustScoreManager.js';

const MAX_FUTURE_SKEW_MS = 300_000;

export class AdaptiveRouter {
  private topology: TopologyManager;
  private trustManager?: TrustScoreManager;
  private backpressuredNodes = new Map<string, { loadLevel: number; expiresAt: number; signalTs: number }>();

  constructor(topology: TopologyManager, trustManager?: TrustScoreManager) {
    this.topology = topology;
    this.trustManager = trustManager;
  }

  handleBackpressure(signal: BackpressureSignal, ttlMs: number = 30_000, nowMs: number = Date.now()): boolean {
    if (!LoadManager.verifyBackpressureSignal(signal)) {
      return false;
    }
    const ts = new Date(signal.timestamp).getTime();
    if (Number.isNaN(ts) || nowMs - ts > ttlMs || ts - nowMs > MAX_FUTURE_SKEW_MS) {
      return false;
    }
    const prev = this.backpressuredNodes.get(signal.senderDID);
    if (prev && ts < prev.signalTs) {
      return false;
    }
    this.backpressuredNodes.set(signal.senderDID, {
      loadLevel: signal.loadLevel,
      expiresAt: nowMs + ttlMs,
      signalTs: ts,
    });
    return true;
  }

  /**
   * Select best path from `sourceDID` to `targetDID`:
   * 1. Exclude untrusted nodes (trust score <= 10)
   * 2. Prefer uncongested (<80% load) paths
   * 3. Prefer fewer hops, then lower max load, then higher trust
   */
  selectOptimalPath(
    sourceDID: string,
    targetDID: string,
    nowMs: number = Date.now()
  ): string[] | null {
    this.pruneBackpressure(nowMs);
    const candidates = this.topology.findAllPaths(sourceDID, targetDID);
    if (candidates.length === 0) return null;

    const valid = candidates.filter((path) => {
      const intermediates = path.slice(0, -1);
      return intermediates.every((did) => !this.trustManager || !this.trustManager.isExcluded(did));
    });
    if (valid.length === 0) return null;

    const scored = valid.map((path) => {
      const intermediates = path.slice(0, -1);
      const maxLoad = intermediates.reduce((max, did) => {
        const bp = this.backpressuredNodes.get(did)?.loadLevel ?? 0;
        const topoLoad = this.topology.getNode(did)?.loadLevel ?? 0;
        return Math.max(max, bp, topoLoad);
      }, 0);
      const avgTrust =
        intermediates.length === 0
          ? 100
          : intermediates.reduce((sum, did) => sum + (this.trustManager?.getScore(did) ?? 50), 0) /
            intermediates.length;
      return { path, hops: path.length, maxLoad, avgTrust };
    });

    scored.sort((a, b) => {
      const aCongested = a.maxLoad >= 80 ? 1 : 0;
      const bCongested = b.maxLoad >= 80 ? 1 : 0;
      if (aCongested !== bCongested) return aCongested - bCongested;
      if (a.hops !== b.hops) return a.hops - b.hops;
      if (a.maxLoad !== b.maxLoad) return a.maxLoad - b.maxLoad;
      return b.avgTrust - a.avgTrust;
    });

    return scored[0].path;
  }

  /**
   * Eclipse-attack check: computes the exact maximum number of internally node-disjoint
   * trusted paths from `sourceDID` to `targetDID` using vertex-split Edmonds-Karp max-flow.
   */
  hasEclipseResistance(sourceDID: string, targetDID: string, minIndependentPaths: number = 3): boolean {
    if (sourceDID === targetDID) return true;
    const snap = this.topology.getSnapshot();
    const cap = new Map<string, Map<string, number>>();

    const addEdge = (u: string, v: string, c: number) => {
      let m = cap.get(u);
      if (!m) {
        m = new Map();
        cap.set(u, m);
      }
      m.set(v, (m.get(v) ?? 0) + c);
      if (!cap.has(v)) cap.set(v, new Map());
      if (!cap.get(v)!.has(u)) cap.get(v)!.set(u, 0);
    };

    const isUsableIntermediate = (did: string): boolean => {
      const node = snap.nodes.get(did);
      if (node && !node.reachable) return false;
      if (this.trustManager?.isExcluded(did)) return false;
      return true;
    };

    const inKey = (d: string) => `in:${d}`;
    const outKey = (d: string) => `out:${d}`;

    // Build vertex-split residual graph over trusted reachable nodes
    for (const [u, edges] of snap.edges.entries()) {
      if (u !== sourceDID && u !== targetDID && !isUsableIntermediate(u)) continue;
      if (u !== sourceDID && u !== targetDID) {
        addEdge(inKey(u), outKey(u), 1);
      }
      for (const e of edges) {
        const v = e.targetDID;
        if (v !== targetDID && v !== sourceDID && !isUsableIntermediate(v)) continue;
        if (v === targetDID) {
          const tNode = snap.nodes.get(v);
          if (tNode && !tNode.reachable) continue;
        }
        const from = u === sourceDID ? outKey(sourceDID) : outKey(u);
        const to = v === targetDID ? inKey(targetDID) : inKey(v);
        addEdge(from, to, 1);
      }
    }

    const src = outKey(sourceDID);
    const dst = inKey(targetDID);
    let flow = 0;

    while (flow < minIndependentPaths) {
      const parent = new Map<string, string>();
      const queue: string[] = [src];
      let head = 0;
      parent.set(src, src);

      while (head < queue.length && !parent.has(dst)) {
        const cur = queue[head++];
        const adj = cap.get(cur);
        if (!adj) continue;
        for (const [next, rem] of adj.entries()) {
          if (rem > 0 && !parent.has(next)) {
            parent.set(next, cur);
            queue.push(next);
          }
        }
      }

      if (!parent.has(dst)) break;

      let v = dst;
      while (v !== src) {
        const u = parent.get(v)!;
        cap.get(u)!.set(v, cap.get(u)!.get(v)! - 1);
        cap.get(v)!.set(u, cap.get(v)!.get(u)! + 1);
        v = u;
      }
      flow += 1;
    }

    return flow >= minIndependentPaths;
  }

  private pruneBackpressure(nowMs: number): void {
    for (const [did, info] of this.backpressuredNodes.entries()) {
      if (nowMs >= info.expiresAt) {
        this.backpressuredNodes.delete(did);
      }
    }
  }
}
