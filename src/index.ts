/**
 * @playdatetech/core — PlayDateTech Decentralized Trust & Full Mesh Protocol
 *
 * Public SDK entrypoint exporting all protocol primitives, Relay Contribution Layer,
 * Multi-Hop Mesh Relay, and Full Mesh Network Layers 2–7.
 */

// Core Primitives
export * from './primitives/identity.js';
export * from './primitives/encryption.js';
export * from './primitives/crdtSync.js';
export * from './primitives/crdtExtensions.js';
export * from './primitives/encryptedStorage.js';
export * from './primitives/storageBackends.js';
export * from './primitives/auditLog.js';
export * from './primitives/credentials.js';
export * from './primitives/ratchet.js';
export * from './primitives/groupEncryption.js';
export * from './primitives/socialRecovery.js';

// Relay Contribution Layer (/playdate/relay/1.0.0)
export * from './relay/capabilityDetection.js';
export * from './relay/relayServer.js';
export * from './relay/relayDiscovery.js';
export * from './relay/relayContribution.js';
export * from './relay/bootstrapRelay.js';

// Multi-Hop Mesh Relay (/playdate/mesh/1.0.0)
export * from './mesh/types.js';
export * from './mesh/onionEncryption.js';
export * from './mesh/padding.js';
export * from './mesh/chunking.js';
export * from './mesh/pathDiscovery.js';
export * from './mesh/hopRouter.js';
export * from './mesh/messageStore.js';
export * from './mesh/meshNode.js';
export * from './mesh/pubsub.js';
export * from './mesh/capabilities.js';

// Full Mesh Layers 2–7
export * from './mesh/naming/nameRegistry.js';
export * from './mesh/naming/nameResolver.js';
export * from './mesh/gossipDht.js';
export * from './mesh/topology/topologyManager.js';
export * from './mesh/topology/neighborAnnouncer.js';
export * from './mesh/congestion/loadManager.js';
export * from './mesh/congestion/adaptiveRouter.js';
export * from './mesh/security/trustScoreManager.js';
export * from './mesh/security/sybilDefense.js';
export * from './mesh/gateway/gatewayManager.js';
export * from './mesh/gateway/internetBridge.js';
export * from './mesh/gateway/fetchForwarder.js';
export * from './mesh/transport/transportManager.js';
export * from './mesh/transport/baseRadioTransport.js';
export * from './mesh/transport/wifiDirectTransport.js';
export * from './mesh/transport/bluetoothTransport.js';
export * from './mesh/transport/loraTransport.js';
export * from './mesh/transport/webrtcTransport.js';
export * from './mesh/transport/broadcastChannelTransport.js';
export * from './mesh/transport/tcpMeshLink.js';
export * from './mesh/transport/transportManagerLinkAdapter.js';

// Unified Coordinator & Interop Vectors
export * from './playDateNode.js';
export * from './vectors.js';
