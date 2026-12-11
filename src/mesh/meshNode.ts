/**
 * PlayDateTech Multi-Hop Mesh Relay — MeshNode Orchestrator (/playdate/mesh/1.0.0)
 *
 * Combines PathDiscovery, Authenticated OnionEncryption, HopRouter, and MessageStore
 * into a single mesh node with hop-by-hop reverse-routed ACKs, sender-bound ACK
 * validation, bounded state maps, and policy-gated epidemic DTN carry-forward.
 */

import {
  decryptBytes,
  encryptBytes,
  signObject,
  verifyObjectWithDID,
  type EncryptedPayload,
} from '../primitives/encryption.js';
import { didToBoxPublicKey, isValidDID, type PlayDateIdentity } from '../primitives/identity.js';
import { ChunkReassembler, decodeChunkPacket, encodeChunkPacket, splitPayloadIntoChunks } from './chunking.js';
import type { AdaptiveRouter } from './congestion/adaptiveRouter.js';
import type { LoadManager } from './congestion/loadManager.js';
import { buildOnionPacket } from './onionEncryption.js';
import { PathDiscovery } from './pathDiscovery.js';
import { HopRouter } from './hopRouter.js';
import { MessageStore } from './messageStore.js';
import {
  PROOF_OF_WORK_DIFFICULTY,
  verifyDIDRegistration,
  type DIDRegistration,
} from './security/sybilDefense.js';
import type { TrustScoreManager } from './security/trustScoreManager.js';
import type { TopologyManager } from './topology/topologyManager.js';
import type {
  DeliveryConfirmation,
  MeshNetworkStats,
  MeshRoutingEnvelope,
  MeshSendOptions,
  MeshSendResult,
  PathDiscoveryRequest,
  PathDiscoveryResponse,
} from './types.js';

export interface EpidemicCarryPacket {
  messageId: string;
  senderDID: string;
  recipientDID: string;
  encryptedPayload: EncryptedPayload;
  ttl: number;
  hops: string[];
  signature: string;
}

export interface MeshLinkAdapter {
  getNeighbors(): Array<{ did: string; latencyMs: number }>;
  sendDiscoveryRequest(neighborDID: string, req: PathDiscoveryRequest): Promise<void>;
  sendDiscoveryResponse(nextHopOrSeekerDID: string, res: PathDiscoveryResponse): Promise<void>;
  sendEnvelope(nextHopDID: string, envelope: MeshRoutingEnvelope): Promise<void>;
  sendAck?(nextHopOrSenderDID: string, confirmation: DeliveryConfirmation): Promise<void>;
  sendEpidemic?(neighborDID: string, packet: EpidemicCarryPacket): Promise<void>;
}

export type MeshMessageHandler = (senderDID: string, payload: Uint8Array, messageId: string) => void;
export type MeshAckHandler = (confirmation: DeliveryConfirmation) => void;

export interface MeshNodeOptions {
  discoveryTimeoutMs?: number;
  trustManager?: TrustScoreManager;
  loadManager?: LoadManager;
  adaptiveRouter?: AdaptiveRouter;
  topology?: TopologyManager;
  requirePoW?: boolean;
  powDifficulty?: number;
}

const MAX_TRACKED_ACKS = 2_000;
const MAX_SENT_TRACKED = 2_000;
const MAX_SEEN_EPIDEMIC = 5_000;
const MAX_CARRIED_EPIDEMIC = 100;
const MAX_ADMITTED_PEERS = 10_000;
const MAX_EPIDEMIC_TTL = 10;

function setBoundedMap<K, V>(map: Map<K, V>, key: K, value: V, maxSize: number): void {
  while (map.size >= maxSize) {
    map.delete(map.keys().next().value!);
  }
  map.set(key, value);
}

function addBoundedSet<T>(set: Set<T>, value: T, maxSize: number): void {
  while (set.size >= maxSize) {
    set.delete(set.values().next().value!);
  }
  set.add(value);
}

export class MeshNode {
  readonly identity: PlayDateIdentity;
  readonly pathDiscovery: PathDiscovery;
  readonly hopRouter: HopRouter;
  readonly messageStore: MessageStore;
  readonly reassembler = new ChunkReassembler();

  private link: MeshLinkAdapter;
  private handlers: MeshMessageHandler[] = [];
  private ackHandlers: MeshAckHandler[] = [];
  private sentMessageRecipients = new Map<string, string>(); // messageId -> recipientDID
  private receivedAcks = new Map<string, DeliveryConfirmation>();
  private forwardedAckIds = new Set<string>();
  private seenEpidemicIds = new Set<string>();
  private carriedEpidemic = new Map<string, EpidemicCarryPacket>();
  private admittedPeers = new Set<string>();
  private trustManager?: TrustScoreManager;
  private loadManager?: LoadManager;
  private adaptiveRouter?: AdaptiveRouter;
  private topology?: TopologyManager;
  private requirePoW: boolean;
  private powDifficulty: number;
  private online = true;

  constructor(
    identity: PlayDateIdentity,
    link: MeshLinkAdapter,
    options: MeshNodeOptions = {}
  ) {
    this.identity = identity;
    this.link = link;
    this.trustManager = options.trustManager;
    this.loadManager = options.loadManager;
    this.adaptiveRouter = options.adaptiveRouter;
    this.topology = options.topology;
    this.requirePoW = options.requirePoW ?? false;
    this.powDifficulty = options.powDifficulty ?? PROOF_OF_WORK_DIFFICULTY;
    this.admittedPeers.add(identity.did);

    this.pathDiscovery = new PathDiscovery(
      identity,
      {
        getDirectNeighbors: () => (this.online ? this.link.getNeighbors() : []),
        sendDiscoveryRequest: (n, req) => this.link.sendDiscoveryRequest(n, req),
        sendDiscoveryResponse: (t, res) => this.link.sendDiscoveryResponse(t, res),
      },
      {
        discoveryTimeoutMs: options.discoveryTimeoutMs ?? 20,
        trustManager: this.trustManager,
        isPeerAllowed: (did) => this.isPeerAllowed(did),
      }
    );

    this.hopRouter = new HopRouter(
      identity,
      {
        forwardEnvelope: (nextHop, env) => this.link.sendEnvelope(nextHop, env),
        onLocalDelivery: async (messageId, senderDID, payload, reversePath) => {
          await this.handleDeliveredPayload(messageId, senderDID, payload, reversePath);
        },
      },
      {
        loadManager: this.loadManager,
        trustManager: this.trustManager,
      }
    );

    this.messageStore = new MessageStore();
  }

  configurePolicies(options: Omit<MeshNodeOptions, 'discoveryTimeoutMs'>): void {
    if (options.trustManager !== undefined) this.trustManager = options.trustManager;
    if (options.loadManager !== undefined) this.loadManager = options.loadManager;
    if (options.adaptiveRouter !== undefined) this.adaptiveRouter = options.adaptiveRouter;
    if (options.topology !== undefined) this.topology = options.topology;
    if (options.requirePoW !== undefined) this.requirePoW = options.requirePoW;
    if (options.powDifficulty !== undefined) this.powDifficulty = options.powDifficulty;

    this.pathDiscovery.setPolicies({
      trustManager: this.trustManager,
      isPeerAllowed: (did) => this.isPeerAllowed(did),
    });
    this.hopRouter.setPolicyManagers({
      loadManager: this.loadManager,
      trustManager: this.trustManager,
    });
  }

  async admitPeerPoW(registration: DIDRegistration): Promise<boolean> {
    const valid = await verifyDIDRegistration(registration, this.powDifficulty);
    if (valid) {
      addBoundedSet(this.admittedPeers, registration.did, MAX_ADMITTED_PEERS);
    }
    return valid;
  }

  exportAdmittedPeers(): string[] {
    return Array.from(this.admittedPeers);
  }

  importAdmittedPeers(peers: string[]): void {
    this.admittedPeers.clear();
    this.admittedPeers.add(this.identity.did);
    for (const did of peers) {
      if (isValidDID(did)) {
        addBoundedSet(this.admittedPeers, did, MAX_ADMITTED_PEERS);
      }
    }
  }

  isPeerAllowed(did: string): boolean {
    if (this.trustManager?.isExcluded(did)) return false;
    if (this.requirePoW && !this.admittedPeers.has(did)) return false;
    return true;
  }

  private async handleDeliveredPayload(
    messageId: string,
    senderDID: string,
    payload: Uint8Array,
    reversePath?: string[]
  ): Promise<void> {
    const chunk = decodeChunkPacket(payload);
    if (chunk) {
      const assembled = await this.reassembler.addChunk(senderDID, chunk);
      if (assembled.complete && assembled.payload) {
        for (const h of this.handlers) {
          h(senderDID, assembled.payload, chunk.transferId);
        }
      }
    } else {
      for (const h of this.handlers) {
        h(senderDID, payload, messageId);
      }
    }

    if (this.link.sendAck) {
      const rev = reversePath && reversePath.length > 0 ? [...reversePath] : [senderDID];
      const core = {
        messageId,
        recipientDID: this.identity.did,
        timestamp: new Date().toISOString(),
      };
      const ack: DeliveryConfirmation = {
        ...core,
        reversePath: rev,
        signature: signObject(core, this.identity.edSecretKey),
      };
      const nextHop = rev[0];
      try {
        await this.link.sendAck(nextHop, ack);
      } catch {
        // Best-effort ACK delivery when next hop/sender is offline
      }
    }
  }

  setOnline(online: boolean): void {
    this.online = online;
  }

  isOnline(): boolean {
    return this.online;
  }

  onMessage(handler: MeshMessageHandler): void {
    this.handlers.push(handler);
  }

  onAck(handler: MeshAckHandler): void {
    this.ackHandlers.push(handler);
  }

  getAck(messageId: string): DeliveryConfirmation | undefined {
    return this.receivedAcks.get(messageId);
  }

  private verifyAckSignature(confirmation: DeliveryConfirmation): boolean {
    if (!confirmation || !isValidDID(confirmation.recipientDID) || !confirmation.messageId) {
      return false;
    }
    const core = {
      messageId: confirmation.messageId,
      recipientDID: confirmation.recipientDID,
      timestamp: confirmation.timestamp,
    };
    if (verifyObjectWithDID(core, confirmation.signature, confirmation.recipientDID)) {
      return true;
    }
    const { signature, ...unsigned } = confirmation;
    return verifyObjectWithDID(unsigned, signature, confirmation.recipientDID);
  }

  receiveAck(confirmation: DeliveryConfirmation): boolean {
    if (!this.online) return false;
    if (!this.verifyAckSignature(confirmation)) {
      return false;
    }

    const expectedRecipient = this.sentMessageRecipients.get(confirmation.messageId);
    const rev = confirmation.reversePath ?? [];
    const isForSelf =
      expectedRecipient !== undefined ||
      rev.length === 0 ||
      (rev.length === 1 && rev[0] === this.identity.did);

    if (isForSelf) {
      // Prevent intermediate hops from forging ACKs for messages addressed to another recipient
      if (expectedRecipient !== undefined && confirmation.recipientDID !== expectedRecipient) {
        return false;
      }
      setBoundedMap(this.receivedAcks, confirmation.messageId, confirmation, MAX_TRACKED_ACKS);
      this.messageStore.confirmDelivery(confirmation.messageId);
      this.hopRouter.recordExternalConfirmation?.(confirmation.messageId);
      for (const h of this.ackHandlers) {
        h(confirmation);
      }
      return true;
    }

    // Intermediate hop: reverse-forward ACK along reversePath
    if (this.link.sendAck && !this.forwardedAckIds.has(confirmation.messageId)) {
      addBoundedSet(this.forwardedAckIds, confirmation.messageId, MAX_TRACKED_ACKS);
      const remaining = rev[0] === this.identity.did ? rev.slice(1) : [...rev];
      if (remaining.length > 0 && this.isPeerAllowed(remaining[0])) {
        void this.link
          .sendAck(remaining[0], { ...confirmation, reversePath: remaining })
          .catch(() => {});
        return true;
      }
    }
    return false;
  }

  async receiveEpidemic(packet: EpidemicCarryPacket): Promise<'delivered' | 'carried' | 'dropped'> {
    if (!this.online || !Number.isInteger(packet.ttl) || packet.ttl <= 0 || packet.ttl > MAX_EPIDEMIC_TTL) {
      return 'dropped';
    }
    if (!this.isPeerAllowed(packet.senderDID)) {
      return 'dropped';
    }
    if (this.seenEpidemicIds.has(packet.messageId)) return 'dropped';

    const { signature, hops: _, ttl: _t, ...core } = packet;
    if (!verifyObjectWithDID(core, signature, packet.senderDID)) {
      return 'dropped';
    }
    addBoundedSet(this.seenEpidemicIds, packet.messageId, MAX_SEEN_EPIDEMIC);

    if (packet.recipientDID === this.identity.did) {
      const opened = decryptBytes(
        packet.encryptedPayload,
        didToBoxPublicKey(packet.senderDID),
        this.identity.boxSecretKey
      );
      if (!opened) return 'dropped';
      await this.handleDeliveredPayload(packet.messageId, packet.senderDID, new Uint8Array(opened));
      return 'delivered';
    }

    if (packet.ttl > 1) {
      const approxSize = packet.encryptedPayload.ciphertext.length;
      if (this.loadManager && !this.loadManager.canForward(approxSize).allowed) {
        return 'dropped';
      }
      setBoundedMap(
        this.carriedEpidemic,
        packet.messageId,
        {
          ...packet,
          ttl: packet.ttl - 1,
          hops: [...packet.hops, this.identity.did],
        },
        MAX_CARRIED_EPIDEMIC
      );
      return 'carried';
    }
    return 'dropped';
  }

  async receiveDiscoveryRequest(req: PathDiscoveryRequest): Promise<void> {
    if (!this.online || !this.isPeerAllowed(req.seekerDID)) return;
    await this.pathDiscovery.receiveDiscoveryRequest(req);
  }

  receiveDiscoveryResponse(res: PathDiscoveryResponse): void {
    if (!this.online || !this.isPeerAllowed(res.responderDID)) return;
    this.pathDiscovery.receiveDiscoveryResponse(res);
  }

  async receiveEnvelope(env: MeshRoutingEnvelope): Promise<'delivered' | 'forwarded' | 'dropped'> {
    if (!this.online) return 'dropped';
    if (env.signerDID && !this.isPeerAllowed(env.signerDID)) {
      return 'dropped';
    }
    return this.hopRouter.receiveEnvelope(env);
  }

  /**
   * Send a message to `recipientDID` via authenticated multi-hop onion routing.
   * If no path currently exists, queues it in MessageStore for delay-tolerant retry.
   */
  async send(
    message: Uint8Array,
    recipientDID: string,
    options: MeshSendOptions = {}
  ): Promise<MeshSendResult> {
    const messageId = `msg-${globalThis.crypto.randomUUID()}`;
    setBoundedMap(this.sentMessageRecipients, messageId, recipientDID, MAX_SENT_TRACKED);
    const delivered = await this.trySendWithPath(messageId, message, recipientDID);

    if (delivered.sent) {
      return {
        messageId,
        status: delivered.hopPath.length === 1 ? 'delivered' : 'forwarded',
        hopPath: delivered.hopPath,
      };
    }

    // No path available right now -> store for delay-tolerant delivery
    this.messageStore.store(messageId, recipientDID, message, {
      epidemicOptIn: options.epidemicFallback,
    });
    return { messageId, status: 'queued' };
  }

  /**
   * Send arbitrary-sized payloads over the mesh by splitting into verified 48 KB chunks when needed.
   */
  async sendLarge(
    message: Uint8Array,
    recipientDID: string,
    options: MeshSendOptions & { chunkSizeBytes?: number } = {}
  ): Promise<{ transferId: string; chunkCount: number; results: MeshSendResult[] }> {
    const packets = await splitPayloadIntoChunks(message, options.chunkSizeBytes);
    const results: MeshSendResult[] = [];
    for (const pkt of packets) {
      results.push(await this.send(encodeChunkPacket(pkt), recipientDID, options));
    }
    return {
      transferId: packets[0].transferId,
      chunkCount: packets.length,
      results,
    };
  }

  /**
   * Trigger store-and-forward retry (plus epidemic carry-forward for opt-in messages).
   */
  async retryQueuedMessages(): Promise<string[]> {
    if (!this.online) return [];

    // 1. Forward any carried epidemic packets to newly connected neighbors
    if (this.link.sendEpidemic) {
      const neighbors = this.link.getNeighbors().map((n) => n.did);
      for (const [msgId, pkt] of Array.from(this.carriedEpidemic.entries())) {
        let deliveredToTarget = false;
        for (const nDid of neighbors) {
          if (pkt.hops.includes(nDid)) continue;
          try {
            await this.link.sendEpidemic(nDid, pkt);
            if (nDid === pkt.recipientDID) deliveredToTarget = true;
          } catch {
            // Neighbor went offline mid-handover
          }
        }
        if (deliveredToTarget) {
          this.carriedEpidemic.delete(msgId);
        }
      }
    }

    // 2. Retry own queued messages (or hand off to epidemic carrier if opted in)
    const { delivered } = await this.messageStore.retryPending(
      async (stored) => {
        this.pathDiscovery.invalidatePath(stored.recipientDID);
        const res = await this.trySendWithPath(
          stored.messageId,
          stored.plaintextPayload,
          stored.recipientDID
        );
        if (res.sent) return true;

        if (stored.epidemicOptIn && this.link.sendEpidemic) {
          const neighbors = this.link.getNeighbors();
          if (neighbors.length > 0) {
            const encryptedPayload = encryptBytes(
              stored.plaintextPayload,
              didToBoxPublicKey(stored.recipientDID),
              this.identity.boxSecretKey
            );
            const unsignedCore = {
              messageId: stored.messageId,
              senderDID: this.identity.did,
              recipientDID: stored.recipientDID,
              encryptedPayload,
            };
            const packet: EpidemicCarryPacket = {
              ...unsignedCore,
              ttl: 5,
              hops: [this.identity.did],
              signature: signObject(unsignedCore, this.identity.edSecretKey),
            };
            addBoundedSet(this.seenEpidemicIds, stored.messageId, MAX_SEEN_EPIDEMIC);
            let handedOff = 0;
            for (const n of neighbors) {
              try {
                await this.link.sendEpidemic(n.did, packet);
                handedOff += 1;
              } catch {
                // ignore offline neighbor
              }
            }
            return handedOff > 0;
          }
        }
        return false;
      },
      { force: true }
    );
    return delivered;
  }

  getCarriedEpidemicCount(): number {
    return this.carriedEpidemic.size;
  }

  exportPayloadSnapshot(): { queueSize: number; ackCount: number } {
    return {
      queueSize: this.messageStore.getPendingCount(),
      ackCount: this.receivedAcks.size,
    };
  }

  private async trySendWithPath(
    messageId: string,
    message: Uint8Array,
    recipientDID: string
  ): Promise<{ sent: boolean; hopPath: string[] }> {
    if (!this.online) return { sent: false, hopPath: [] };

    const neighbors = this.link.getNeighbors();
    if (this.topology) {
      for (const n of neighbors) {
        this.topology.recordDirectObservation(this.identity.did, n.did, {
          signalStrength: 90,
          latency: n.latencyMs,
          transport: 'wifi-direct',
        });
      }
    }

    let hopPath: string[] | null = null;
    if (this.adaptiveRouter) {
      const adaptivePath = this.adaptiveRouter.selectOptimalPath(this.identity.did, recipientDID);
      if (
        adaptivePath &&
        adaptivePath.length > 0 &&
        neighbors.some((n) => n.did === adaptivePath[0]) &&
        adaptivePath.every((d) => this.isPeerAllowed(d))
      ) {
        hopPath = adaptivePath;
      }
    }

    if (!hopPath) {
      hopPath = await this.pathDiscovery.discoverPath(recipientDID);
    }

    if (!hopPath || hopPath.length === 0) {
      return { sent: false, hopPath: [] };
    }

    // Reverse path back to sender for hop-by-hop signed ACKs (encrypted inside final onion layer)
    const reversePath = [this.identity.did, ...hopPath.slice(0, -1)].reverse();
    const onionPayload = buildOnionPacket(message, hopPath, this.identity, {
      messageId,
      reversePath,
    });

    // Outer envelope uses fresh per-hop ID and sealed metadata (no plaintext hopPath or final recipient)
    const envelope = this.hopRouter.signEnvelope({
      messageId: `hop-${globalThis.crypto.randomUUID()}`,
      senderId: 'onion-sealed',
      recipientId: 'onion-sealed',
      hopPath: [],
      ttl: hopPath.length + 2,
      timestamp: new Date().toISOString(),
      payload: onionPayload,
      payloadSize: onionPayload.length,
    });

    try {
      await this.link.sendEnvelope(hopPath[0], envelope);
      this.trustManager?.recordRelaySuccess(hopPath[0]);
      return { sent: true, hopPath };
    } catch {
      this.trustManager?.recordMessageDrop(hopPath[0]);
      this.pathDiscovery.invalidatePath(recipientDID);
      return { sent: false, hopPath: [] };
    }
  }

  getNetworkStats(): MeshNetworkStats {
    const routerStats = this.hopRouter.getStats();
    return {
      did: this.identity.did,
      directNeighbors: this.online ? this.link.getNeighbors().length : 0,
      cachedPaths: this.pathDiscovery.getRoutingTable().size,
      pendingStoreCount: this.messageStore.getPendingCount(),
      messagesForwarded: routerStats.forwarded,
      messagesDelivered: routerStats.delivered,
    };
  }
}

/**
 * In-memory Virtual Mesh Network for deterministic multi-device simulation & testing.
 */
export class VirtualMeshNetwork {
  private nodes = new Map<string, MeshNode>();
  private links = new Map<string, Map<string, number>>(); // did -> (neighborDID -> latencyMs)
  readonly interceptedEnvelopes: Array<{ from: string; to: string; envelope: MeshRoutingEnvelope }> = [];

  createNode(identity: PlayDateIdentity): MeshNode {
    const did = identity.did;
    this.links.set(did, new Map());

    const adapter: MeshLinkAdapter = {
      getNeighbors: () => {
        const map = this.links.get(did);
        if (!map) return [];
        const result: Array<{ did: string; latencyMs: number }> = [];
        for (const [nDid, latencyMs] of map.entries()) {
          const target = this.nodes.get(nDid);
          if (target?.isOnline()) {
            result.push({ did: nDid, latencyMs });
          }
        }
        return result;
      },
      sendDiscoveryRequest: async (neighborDID, req) => {
        const neighbor = this.nodes.get(neighborDID);
        if (neighbor?.isOnline()) {
          await neighbor.receiveDiscoveryRequest(req);
        }
      },
      sendDiscoveryResponse: async (nextHopDID, res) => {
        const nextHop = this.nodes.get(nextHopDID);
        if (nextHop?.isOnline()) {
          nextHop.receiveDiscoveryResponse(res);
        }
      },
      sendEnvelope: async (nextHopDID, envelope) => {
        const nextNode = this.nodes.get(nextHopDID);
        if (!nextNode || !nextNode.isOnline()) {
          throw new Error(`Next hop ${nextHopDID} is offline`);
        }
        this.interceptedEnvelopes.push({ from: did, to: nextHopDID, envelope });
        await nextNode.receiveEnvelope(envelope);
      },
      sendAck: async (nextHopDID, confirmation) => {
        const nextHop = this.nodes.get(nextHopDID);
        if (nextHop?.isOnline()) {
          nextHop.receiveAck(confirmation);
        }
      },
      sendEpidemic: async (neighborDID, packet) => {
        const neighbor = this.nodes.get(neighborDID);
        if (!neighbor || !neighbor.isOnline()) {
          throw new Error(`Epidemic neighbor ${neighborDID} is offline`);
        }
        await neighbor.receiveEpidemic(packet);
      },
    };

    const node = new MeshNode(identity, adapter, { discoveryTimeoutMs: 5 });
    this.nodes.set(did, node);
    return node;
  }

  connect(didA: string, didB: string, latencyMs: number = 10): void {
    this.links.get(didA)?.set(didB, latencyMs);
    this.links.get(didB)?.set(didA, latencyMs);
  }

  disconnect(didA: string, didB: string): void {
    this.links.get(didA)?.delete(didB);
    this.links.get(didB)?.delete(didA);
  }
}
