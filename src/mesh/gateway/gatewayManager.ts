/**
 * PlayDateTech Full Mesh Layer 6 — Gateway Manager (/playdate/gateway/1.0.0)
 *
 * Discovers voluntary internet-connected gateway devices via DHT, verifies
 * their Ed25519 signatures, and selects optimal gateways by capability & bandwidth.
 */

import { signObject, verifyObjectWithDID } from '../../primitives/encryption.js';
import type { PlayDateIdentity } from '../../primitives/identity.js';

export interface GatewayCapabilities {
  internetBridge: boolean;
  dnsResolver: boolean;
  contentCache: boolean;
}

export interface GatewayAnnouncement {
  deviceDID: string;
  gatewayCapabilities: GatewayCapabilities;
  bandwidth: number; // KB/s
  timestamp: string;
  signature: string;
}

export interface GatewayDHTAdapter {
  announceGateway(record: GatewayAnnouncement): Promise<void>;
  findGateways(): Promise<GatewayAnnouncement[]>;
}

export class MemoryGatewayDHT implements GatewayDHTAdapter {
  private gateways = new Map<string, GatewayAnnouncement>();
  async announceGateway(record: GatewayAnnouncement): Promise<void> {
    this.gateways.set(record.deviceDID, record);
  }
  async findGateways(): Promise<GatewayAnnouncement[]> {
    return Array.from(this.gateways.values());
  }
}

export function createGatewayAnnouncement(
  identity: PlayDateIdentity,
  capabilities: GatewayCapabilities,
  bandwidthKbps: number,
  nowMs: number = Date.now()
): GatewayAnnouncement {
  const unsigned = {
    deviceDID: identity.did,
    gatewayCapabilities: capabilities,
    bandwidth: bandwidthKbps,
    timestamp: new Date(nowMs).toISOString(),
  };
  return {
    ...unsigned,
    signature: signObject(unsigned, identity.edSecretKey),
  };
}

export function verifyGatewayAnnouncement(announcement: GatewayAnnouncement): boolean {
  const { signature, ...unsigned } = announcement;
  return verifyObjectWithDID(unsigned, signature, announcement.deviceDID);
}

export class GatewayManager {
  private dht: GatewayDHTAdapter;
  private maxAnnouncementAgeMs: number;

  constructor(dht: GatewayDHTAdapter, maxAnnouncementAgeMs: number = 3_600_000) {
    this.dht = dht;
    this.maxAnnouncementAgeMs = maxAnnouncementAgeMs;
  }

  async discoverGateways(
    requiredCapability?: keyof GatewayCapabilities,
    nowMs: number = Date.now()
  ): Promise<GatewayAnnouncement[]> {
    const all = await this.dht.findGateways();
    return all
      .filter((g) => verifyGatewayAnnouncement(g))
      .filter((g) => {
        const ts = new Date(g.timestamp).getTime();
        return (
          !Number.isNaN(ts) &&
          nowMs - ts <= this.maxAnnouncementAgeMs &&
          ts - nowMs <= 300_000 &&
          Number.isFinite(g.bandwidth) &&
          g.bandwidth >= 0
        );
      })
      .filter((g) => !requiredCapability || g.gatewayCapabilities[requiredCapability])
      .sort((a, b) => b.bandwidth - a.bandwidth);
  }

  async selectBestGateway(
    requiredCapability?: keyof GatewayCapabilities,
    nowMs: number = Date.now()
  ): Promise<GatewayAnnouncement | null> {
    const list = await this.discoverGateways(requiredCapability, nowMs);
    return list[0] ?? null;
  }
}
