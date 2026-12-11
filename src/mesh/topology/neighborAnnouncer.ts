/**
 * PlayDateTech Full Mesh Layer 3 — Neighbor Announcer
 *
 * Formats and signs periodic NeighborhoodAnnouncements for DHT publication.
 */

import { signObject } from '../../primitives/encryption.js';
import type { PlayDateIdentity } from '../../primitives/identity.js';
import type { NeighborhoodAnnouncement, NeighborRecord } from './topologyManager.js';

export class NeighborAnnouncer {
  private identity: PlayDateIdentity;
  private multiaddr: string;

  constructor(identity: PlayDateIdentity, multiaddr: string) {
    this.identity = identity;
    this.multiaddr = multiaddr;
  }

  createAnnouncement(
    neighbors: NeighborRecord[],
    loadLevel: number = 0,
    nowMs: number = Date.now()
  ): NeighborhoodAnnouncement {
    const unsigned = {
      deviceDID: this.identity.did,
      multiaddr: this.multiaddr,
      neighbors,
      loadLevel,
      timestamp: new Date(nowMs).toISOString(),
    };
    return {
      ...unsigned,
      signature: signObject(unsigned, this.identity.edSecretKey),
    };
  }
}
