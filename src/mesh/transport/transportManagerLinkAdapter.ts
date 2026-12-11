/**
 * PlayDateTech — TransportManagerLinkAdapter
 *
 * Bridges Layer 7 (`TransportManager` + `BroadcastChannelTransport` / `RadioDriver`s)
 * to Layer 1 (`MeshNode` / `MeshLinkAdapter`), enabling multi-hop onion routing,
 * path discovery, signed ACKs, and epidemic carry over any registered transport.
 */

import naclUtil from 'tweetnacl-util';
import { signObject, verifyObjectWithDID } from '../../primitives/encryption.js';
import { isValidDID, type PlayDateIdentity } from '../../primitives/identity.js';
import type { EpidemicCarryPacket, MeshLinkAdapter, MeshNode } from '../meshNode.js';
import type {
  DeliveryConfirmation,
  MeshRoutingEnvelope,
  PathDiscoveryRequest,
  PathDiscoveryResponse,
} from '../types.js';
import type { MeshTransport, TransportManager } from './transportManager.js';

const { decodeBase64, encodeBase64 } = naclUtil;

type LinkWireFrame =
  | { type: 'link_hello'; did: string; address: string; timestamp: string; signature: string }
  | { type: 'discover_req'; req: PathDiscoveryRequest }
  | { type: 'discover_res'; res: PathDiscoveryResponse }
  | { type: 'envelope'; env: Omit<MeshRoutingEnvelope, 'payload'> & { payloadBase64: string } }
  | { type: 'ack'; confirmation: DeliveryConfirmation }
  | { type: 'epidemic'; packet: EpidemicCarryPacket };

const TRANSPORT_NAMES: ReadonlyArray<MeshTransport['name']> = [
  'wifi-direct',
  'bluetooth',
  'webrtc',
  'lora',
];

export class TransportManagerLinkAdapter implements MeshLinkAdapter {
  readonly identity: PlayDateIdentity;
  readonly transportManager: TransportManager;
  readonly localAddress: string;

  private attachedNode?: MeshNode;
  private didToAddress = new Map<string, string>();
  private addressToDid = new Map<string, string>();
  private attachedTransports = new Set<MeshTransport>();

  constructor(
    identity: PlayDateIdentity,
    transportManager: TransportManager,
    options: { localAddress?: string } = {}
  ) {
    this.identity = identity;
    this.transportManager = transportManager;
    this.localAddress = options.localAddress ?? identity.did;
  }

  attachNode(node: MeshNode): void {
    this.attachedNode = node;
  }

  registerPeerAddress(peerDID: string, address: string): void {
    if (!isValidDID(peerDID) || peerDID === this.identity.did) return;
    this.didToAddress.set(peerDID, address);
    this.addressToDid.set(address, peerDID);
  }

  /**
   * Bind receive listeners on all registered transports and discover reachable peers.
   */
  async syncPeers(): Promise<Array<{ did: string; latencyMs: number }>> {
    for (const name of TRANSPORT_NAMES) {
      const transport = this.transportManager.getTransport(name);
      if (!transport || !transport.available) continue;

      if (!this.attachedTransports.has(transport)) {
        this.attachedTransports.add(transport);
        await transport.receive((data, fromAddress) => {
          void this.handleIncomingBytes(data, fromAddress);
        });
      }

      const addresses = await transport.discover();
      for (const addr of addresses) {
        if (addr === this.localAddress || addr === this.identity.did) continue;
        if (isValidDID(addr)) {
          this.registerPeerAddress(addr, addr);
        } else if (!this.addressToDid.has(addr)) {
          await this.sendHello(addr).catch(() => {});
        }
      }
    }
    return this.getNeighbors();
  }

  private async sendHello(targetAddress: string): Promise<void> {
    const core = {
      did: this.identity.did,
      address: this.localAddress,
      timestamp: new Date().toISOString(),
    };
    const hello: LinkWireFrame = {
      type: 'link_hello',
      ...core,
      signature: signObject(core, this.identity.edSecretKey),
    };
    const bytes = new TextEncoder().encode(JSON.stringify(hello));
    await this.transportManager.send(bytes, targetAddress);
  }

  private resolveTargetAddress(peerDID: string): string {
    return this.didToAddress.get(peerDID) ?? peerDID;
  }

  private async sendWireFrame(peerDID: string, frame: LinkWireFrame): Promise<void> {
    const targetAddr = this.resolveTargetAddress(peerDID);
    const bytes = new TextEncoder().encode(JSON.stringify(frame));
    await this.transportManager.send(bytes, targetAddr);
  }

  private async handleIncomingBytes(data: Uint8Array, fromAddress: string): Promise<void> {
    let frame: LinkWireFrame;
    try {
      frame = JSON.parse(new TextDecoder().decode(data)) as LinkWireFrame;
    } catch {
      return;
    }

    if (!frame || typeof frame !== 'object' || typeof frame.type !== 'string') {
      return;
    }

    if (frame.type === 'link_hello') {
      const ts = new Date(frame.timestamp).getTime();
      const core = { did: frame.did, address: frame.address, timestamp: frame.timestamp };
      if (
        !isValidDID(frame.did) ||
        Number.isNaN(ts) ||
        Math.abs(Date.now() - ts) > 300_000 ||
        !verifyObjectWithDID(core, frame.signature, frame.did)
      ) {
        return;
      }
      const hadPeer = this.didToAddress.has(frame.did);
      const boundAddr = fromAddress || frame.address;
      this.registerPeerAddress(frame.did, boundAddr);
      if (!hadPeer) {
        await this.sendHello(boundAddr).catch(() => {});
      }
      return;
    }

    if (!this.attachedNode) return;

    try {
      if (frame.type === 'discover_req') {
        await this.attachedNode.receiveDiscoveryRequest(frame.req);
      } else if (frame.type === 'discover_res') {
        this.attachedNode.receiveDiscoveryResponse(frame.res);
      } else if (frame.type === 'envelope') {
        const { payloadBase64, ...rest } = frame.env;
        await this.attachedNode.receiveEnvelope({ ...rest, payload: decodeBase64(payloadBase64) });
      } else if (frame.type === 'ack') {
        this.attachedNode.receiveAck(frame.confirmation);
      } else if (frame.type === 'epidemic') {
        await this.attachedNode.receiveEpidemic(frame.packet);
      }
    } catch {
      // Ignore malformed frame payloads without crashing event loop
    }
  }

  getNeighbors(): Array<{ did: string; latencyMs: number }> {
    return Array.from(this.didToAddress.keys()).map((did) => ({ did, latencyMs: 15 }));
  }

  async sendDiscoveryRequest(neighborDID: string, req: PathDiscoveryRequest): Promise<void> {
    await this.sendWireFrame(neighborDID, { type: 'discover_req', req });
  }

  async sendDiscoveryResponse(seekerDID: string, res: PathDiscoveryResponse): Promise<void> {
    await this.sendWireFrame(seekerDID, { type: 'discover_res', res });
  }

  async sendEnvelope(nextHopDID: string, envelope: MeshRoutingEnvelope): Promise<void> {
    const { payload, ...rest } = envelope;
    await this.sendWireFrame(nextHopDID, {
      type: 'envelope',
      env: { ...rest, payloadBase64: encodeBase64(payload) },
    });
  }

  async sendAck(senderDID: string, confirmation: DeliveryConfirmation): Promise<void> {
    await this.sendWireFrame(senderDID, { type: 'ack', confirmation });
  }

  async sendEpidemic(neighborDID: string, packet: EpidemicCarryPacket): Promise<void> {
    await this.sendWireFrame(neighborDID, { type: 'epidemic', packet });
  }
}
