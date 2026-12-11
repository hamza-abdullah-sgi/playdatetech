/**
 * PlayDateTech Mesh Protocol — Shared Types & Protocol Identifiers
 */

export const PROTOCOL_IDS = {
  RELAY: '/playdate/relay/1.0.0',
  MESH: '/playdate/mesh/1.0.0',
  PUBSUB: '/playdate/pubsub/1.0.0',
  CAPS: '/playdate/caps/1.0.0',
  NAMING: '/playdate/naming/1.0.0',
  TOPOLOGY: '/playdate/topology/1.0.0',
  CONGESTION: '/playdate/congestion/1.0.0',
  TRUST: '/playdate/trust/1.0.0',
  GATEWAY: '/playdate/gateway/1.0.0',
  TRANSPORT: '/playdate/transport/1.0.0',
} as const;

export type MeshMessageType =
  | 'DISCOVER_REQUEST'
  | 'DISCOVER_RESPONSE'
  | 'ROUTE_MESSAGE'
  | 'DELIVERY_CONFIRM'
  | 'DELIVERY_FAIL'
  | 'ANNOUNCE_MESH';

export interface MeshRoutingEnvelope {
  messageId: string;
  /** Onion-encrypted / opaque sender token; intermediate hops do not learn real sender DID */
  senderId: string;
  recipientId: string;
  /** Remaining hops including recipientDID; each hop strips itself */
  hopPath: string[];
  ttl: number;
  timestamp: string;
  /** Ed25519 signature by the current hop or sender (verifiable without exposing sender if onion-sealed) */
  signature: string;
  /** Signer DID for hop-by-hop or end-to-end envelope authentication */
  signerDID?: string;
  payload: Uint8Array;
  payloadSize: number;
}

export interface PathDiscoveryRequest {
  requestId: string;
  seekerDID: string;
  targetDID: string;
  pathSoFar: string[];
  ttl: number;
  maxTtl?: number;
  timestamp: string;
  signature: string;
}

export interface PathDiscoveryResponse {
  requestId: string;
  path: string[];
  reversePath?: string[];
  latency: number;
  responderDID: string;
  signature: string;
}

export interface DeliveryConfirmation {
  messageId: string;
  recipientDID: string;
  reversePath: string[];
  timestamp: string;
  signature: string;
}

export interface CachedPath {
  path: string[];
  latency: number;
  discoveredAt: number;
  expiresAt: number;
}

export interface StoredMessage {
  messageId: string;
  recipientDID: string;
  plaintextPayload: Uint8Array;
  envelope?: MeshRoutingEnvelope;
  firstAttempt: string;
  lastAttempt: string;
  nextRetryAt: number;
  attempts: number;
  expiresAt: string;
  epidemicOptIn?: boolean;
}

export const STORE_LIMITS = {
  maxMessages: 100,
  maxMessageSize: 65_536, // 64 KB
  maxAge: 86_400_000, // 24 hours
  retryInterval: 30_000, // 30 seconds
  maxRetryInterval: 600_000, // 10 minutes
} as const;

export interface MeshSendOptions {
  epidemicFallback?: boolean;
  timeoutMs?: number;
}

export interface MeshSendResult {
  messageId: string;
  status: 'delivered' | 'forwarded' | 'queued';
  hopPath?: string[];
}

export interface MeshNetworkStats {
  did: string;
  directNeighbors: number;
  cachedPaths: number;
  pendingStoreCount: number;
  messagesForwarded: number;
  messagesDelivered: number;
}
