/**
 * PlayDateTech — Unified Full-Stack PlayDateNode Coordinator
 *
 * Ties Core Primitives (identity, encrypted vault, audit log, VCs, revocation,
 * Double-Ratchet session) together with Layer 1 MeshNode, Layer 2 `.playdate`
 * naming, Layers 3–5 topology/congestion/trust routing, Layer 6 gateway, and
 * Layer 7 transport selection under one cohesive SDK entrypoint.
 */

import { TamperEvidentAuditLog, type AuditLogEntry } from './primitives/auditLog.js';
import {
  issueVerifiableCredential,
  RevocationRegistry,
  verifyVerifiableCredential,
  type IssueCredentialOptions,
  type VerifiableCredential,
} from './primitives/credentials.js';
import { EncryptedLocalStorage, MemoryStorageBackend, type StorageBackend } from './primitives/encryptedStorage.js';
import { signObject, verifyObjectWithDID } from './primitives/encryption.js';
import { createIdentity, exportIdentity, importIdentity, type ExportedIdentity, type PlayDateIdentity } from './primitives/identity.js';
import { ForwardSecretSession } from './primitives/ratchet.js';
import { AdaptiveRouter } from './mesh/congestion/adaptiveRouter.js';
import { LoadManager, type MeshLoadLimits } from './mesh/congestion/loadManager.js';
import { GatewayManager, MemoryGatewayDHT, type GatewayDHTAdapter } from './mesh/gateway/gatewayManager.js';
import { MeshNode, VirtualMeshNetwork } from './mesh/meshNode.js';
import type { SerializedStoredMessage } from './mesh/messageStore.js';
import { MemoryNamingDHT, NameRegistry, type NamingDHTAdapter } from './mesh/naming/nameRegistry.js';
import { NameResolver } from './mesh/naming/nameResolver.js';
import { mineDIDRegistration, type DIDRegistration } from './mesh/security/sybilDefense.js';
import { TrustScoreManager, type DeviceTrustScore } from './mesh/security/trustScoreManager.js';
import { TopologyManager, type DeviceNode, type EdgeRecord } from './mesh/topology/topologyManager.js';
import { TransportManager } from './mesh/transport/transportManager.js';
import { TransportManagerLinkAdapter } from './mesh/transport/transportManagerLinkAdapter.js';
import type { DeliveryConfirmation, MeshSendOptions, MeshSendResult } from './mesh/types.js';

export interface PlayDateNodeOptions {
  identity?: PlayDateIdentity;
  meshNetwork?: VirtualMeshNetwork;
  meshNode?: MeshNode;
  transportManager?: TransportManager;
  localTransportAddress?: string;
  storageBackend?: StorageBackend;
  storageIterations?: number;
  namingDHT?: NamingDHTAdapter;
  gatewayDHT?: GatewayDHTAdapter;
  loadLimits?: Partial<Omit<MeshLoadLimits, 'currentLoad'>>;
  requirePoW?: boolean;
  powDifficulty?: number;
}

export interface PlayDateNodeSnapshot {
  version: 1;
  identity: ExportedIdentity;
  auditEntries: AuditLogEntry[];
  pendingMessages: SerializedStoredMessage[];
  trustScores: DeviceTrustScore[];
  topology: { nodes: DeviceNode[]; edges: Array<[string, EdgeRecord[]]>; updatedAt: number };
  revocations: ReturnType<RevocationRegistry['exportEntries']>;
  registration?: DIDRegistration;
  admittedPeers?: string[];
  snapshotSignature?: string;
}

export class PlayDateNode {
  readonly identity: PlayDateIdentity;
  readonly vault: EncryptedLocalStorage;
  readonly auditLog = new TamperEvidentAuditLog();
  readonly revocations = new RevocationRegistry();
  readonly namingDHT: NamingDHTAdapter;
  readonly nameRegistry: NameRegistry;
  readonly nameResolver: NameResolver;
  readonly topology = new TopologyManager();
  readonly trust = new TrustScoreManager();
  readonly loadManager: LoadManager;
  readonly adaptiveRouter: AdaptiveRouter;
  readonly gatewayDHT: GatewayDHTAdapter;
  readonly gatewayManager: GatewayManager;
  readonly transportManager: TransportManager;
  readonly transportLink?: TransportManagerLinkAdapter;
  readonly mesh: MeshNode;
  readonly powDifficulty?: number;

  private registration?: DIDRegistration;

  constructor(options: PlayDateNodeOptions = {}) {
    this.identity = options.identity ?? createIdentity();
    this.vault = new EncryptedLocalStorage(
      options.storageBackend ?? new MemoryStorageBackend(),
      options.storageIterations ?? 100_000
    );
    this.namingDHT = options.namingDHT ?? new MemoryNamingDHT();
    this.nameRegistry = new NameRegistry(this.namingDHT);
    this.nameResolver = new NameResolver(this.namingDHT);
    this.loadManager = new LoadManager(this.identity, {
      maxForwardPerSecond: 50,
      maxForwardBandwidth: 1024 * 1024, // 1 MB/s accommodates multi-chunk onion transfers
      ...options.loadLimits,
    });
    this.adaptiveRouter = new AdaptiveRouter(this.topology, this.trust);
    this.gatewayDHT = options.gatewayDHT ?? new MemoryGatewayDHT();
    this.gatewayManager = new GatewayManager(this.gatewayDHT);
    this.transportManager = options.transportManager ?? new TransportManager();
    this.powDifficulty = options.powDifficulty;

    const policyConfig = {
      trustManager: this.trust,
      loadManager: this.loadManager,
      adaptiveRouter: this.adaptiveRouter,
      topology: this.topology,
      requirePoW: options.requirePoW ?? false,
      powDifficulty: options.powDifficulty,
    };

    if (options.meshNode) {
      this.mesh = options.meshNode;
      this.mesh.configurePolicies(policyConfig);
    } else if (options.meshNetwork) {
      this.mesh = options.meshNetwork.createNode(this.identity);
      this.mesh.configurePolicies(policyConfig);
    } else if (options.transportManager) {
      this.transportLink = new TransportManagerLinkAdapter(this.identity, this.transportManager, {
        localAddress: options.localTransportAddress,
      });
      this.mesh = new MeshNode(this.identity, this.transportLink, policyConfig);
      this.transportLink.attachNode(this.mesh);
    } else {
      this.mesh = new VirtualMeshNetwork().createNode(this.identity);
      this.mesh.configurePolicies(policyConfig);
    }
  }

  async syncTransportPeers(): Promise<Array<{ did: string; latencyMs: number }>> {
    if (!this.transportLink) return [];
    return this.transportLink.syncPeers();
  }

  async admitPeerPoW(registration: DIDRegistration): Promise<boolean> {
    return this.mesh.admitPeerPoW(registration);
  }

  async unlockVault(secret: string | Uint8Array = this.identity.edSecretKey): Promise<void> {
    await this.vault.unlock(secret);
    await this.auditLog.append(this.identity, 'NODE_VAULT_UNLOCKED', { did: this.identity.did });
  }

  async mineAdmissionPoW(difficulty: number = this.powDifficulty ?? 4): Promise<DIDRegistration> {
    this.registration = await mineDIDRegistration(this.identity, difficulty);
    await this.auditLog.append(this.identity, 'POW_MINED', { difficulty, hash: this.registration.hash });
    return this.registration;
  }

  getRegistration(): DIDRegistration | undefined {
    return this.registration;
  }

  async registerName(label: string, address = `/mesh/${this.identity.did}`, ttlSeconds = 86_400) {
    const res = await this.nameRegistry.register(this.identity, label, address, ttlSeconds);
    if (res.registered) {
      await this.auditLog.append(this.identity, 'NAME_REGISTERED', { label });
    }
    return res;
  }

  async resolveName(label: string) {
    return this.nameResolver.resolve(label);
  }

  async sendToDID(
    did: string,
    payload: Uint8Array | string,
    options: MeshSendOptions = {}
  ): Promise<MeshSendResult> {
    const bytes = typeof payload === 'string' ? new TextEncoder().encode(payload) : payload;
    return this.mesh.send(bytes, did, options);
  }

  async sendToName(
    label: string,
    payload: Uint8Array | string,
    options: MeshSendOptions = {}
  ): Promise<MeshSendResult & { resolvedDID?: string }> {
    const resolved = await this.nameResolver.resolve(label);
    if (!resolved) {
      throw new Error(`Unable to resolve .playdate name: ${label}`);
    }
    const res = await this.sendToDID(resolved.did, payload, options);
    return { ...res, resolvedDID: resolved.did };
  }

  async sendLargeToDID(
    did: string,
    payload: Uint8Array,
    options: MeshSendOptions & { chunkSizeBytes?: number } = {}
  ) {
    return this.mesh.sendLarge(payload, did, options);
  }

  onMessage(handler: (senderDID: string, payload: Uint8Array, messageId: string) => void): void {
    this.mesh.onMessage(handler);
  }

  onAck(handler: (ack: DeliveryConfirmation) => void): void {
    this.mesh.onAck(handler);
  }

  issueCredential<T extends Record<string, unknown>>(
    subjectDID: string,
    claims: T,
    opts: Omit<IssueCredentialOptions<T>, 'issuer' | 'subjectDID' | 'claims'> = {}
  ): VerifiableCredential<T> {
    return issueVerifiableCredential({
      issuer: this.identity,
      subjectDID,
      claims,
      ...opts,
    });
  }

  verifyCredential(vc: VerifiableCredential, nowMs: number = Date.now()) {
    return verifyVerifiableCredential(vc, nowMs, this.revocations);
  }

  async createForwardSecretSession(remoteDID: string): Promise<ForwardSecretSession> {
    return ForwardSecretSession.create(this.identity, remoteDID);
  }

  /**
   * Export a DID-signed snapshot of node state (note: contains ExportedIdentity;
   * for at-rest persistence prefer `exportEncryptedSnapshot(passphrase)`).
   */
  exportSnapshot(): PlayDateNodeSnapshot {
    const unsigned: Omit<PlayDateNodeSnapshot, 'snapshotSignature'> = {
      version: 1,
      identity: exportIdentity(this.identity),
      auditEntries: this.auditLog.exportEntries(),
      pendingMessages: this.mesh.messageStore.exportState(),
      trustScores: this.trust.exportState(),
      topology: this.topology.exportState(),
      revocations: this.revocations.exportEntries(),
      ...(this.registration ? { registration: this.registration } : {}),
      admittedPeers: this.mesh.exportAdmittedPeers(),
    };
    return {
      ...unsigned,
      snapshotSignature: signObject(unsigned, this.identity.edSecretKey),
    };
  }

  /**
   * Export an AES-256-GCM encrypted snapshot protected by a user passphrase so raw private keys
   * are never written in plaintext.
   */
  async exportEncryptedSnapshot(passphrase: string | Uint8Array, iterations = 100_000): Promise<string> {
    const mem = new MemoryStorageBackend();
    const box = new EncryptedLocalStorage(mem, iterations);
    await box.unlock(passphrase);
    await box.set('node_snapshot', this.exportSnapshot());
    return JSON.stringify({
      v: 1,
      salt: mem.getItem('__pdt_storage_salt__'),
      record: mem.getItem('node_snapshot'),
    });
  }

  static async fromEncryptedSnapshot(
    encryptedJson: string,
    passphrase: string | Uint8Array,
    options: Omit<PlayDateNodeOptions, 'identity'> = {}
  ): Promise<PlayDateNode> {
    const parsed = JSON.parse(encryptedJson) as { v: number; salt: string; record: string };
    if (!parsed || parsed.v !== 1 || !parsed.salt || !parsed.record) {
      throw new Error('Invalid encrypted snapshot format');
    }
    const mem = new MemoryStorageBackend();
    mem.setItem('__pdt_storage_salt__', parsed.salt);
    mem.setItem('node_snapshot', parsed.record);
    const box = new EncryptedLocalStorage(mem);
    await box.unlock(passphrase);
    const snapshot = await box.get<PlayDateNodeSnapshot>('node_snapshot');
    if (!snapshot) throw new Error('Missing encrypted node snapshot payload');
    return PlayDateNode.fromSnapshot(snapshot, options);
  }

  static async fromSnapshot(
    snapshot: PlayDateNodeSnapshot,
    options: Omit<PlayDateNodeOptions, 'identity'> = {}
  ): Promise<PlayDateNode> {
    const identity = importIdentity(snapshot.identity);
    const node = new PlayDateNode({ ...options, identity });
    const logCheck = await node.auditLog.importEntries(snapshot.auditEntries);
    if (!logCheck.valid) {
      throw new Error(`Invalid audit log in node snapshot: ${logCheck.reason}`);
    }
    if (snapshot.snapshotSignature !== undefined) {
      const { snapshotSignature, ...unsigned } = snapshot;
      if (!verifyObjectWithDID(unsigned, snapshotSignature, identity.did)) {
        throw new Error('Invalid snapshot signature (tampered node snapshot)');
      }
    }
    node.mesh.messageStore.importState(snapshot.pendingMessages);
    node.trust.importState(snapshot.trustScores);
    node.topology.importState(snapshot.topology);
    node.revocations.importEntries(snapshot.revocations);
    if (snapshot.registration) {
      node.registration = snapshot.registration;
    }
    if (snapshot.admittedPeers) {
      node.mesh.importAdmittedPeers(snapshot.admittedPeers);
    }
    return node;
  }
}
