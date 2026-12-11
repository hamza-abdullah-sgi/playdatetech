import { describe, it, expect, vi } from 'vitest';
import { createIdentity } from '../../src/primitives/identity.js';
import { buildOnionPacket, unwrapOnionLayer } from '../../src/mesh/onionEncryption.js';
import { PathDiscovery } from '../../src/mesh/pathDiscovery.js';
import { HopRouter } from '../../src/mesh/hopRouter.js';
import { MessageStore } from '../../src/mesh/messageStore.js';
import { MeshNode, VirtualMeshNetwork } from '../../src/mesh/meshNode.js';

describe('Multi-Hop Mesh Relay (/playdate/mesh/1.0.0) — Every Function & Method', () => {
  describe('onionEncryption: buildOnionPacket & unwrapOnionLayer', () => {
    it('throws when hopPath is empty and supports single-hop direct delivery', () => {
      const s = createIdentity();
      const r = createIdentity();
      expect(() => buildOnionPacket(new Uint8Array([1]), [], s)).toThrow();

      const pkt = buildOnionPacket(new Uint8Array([9, 8]), [r.did], s);
      const opened = unwrapOnionLayer(pkt, { publicKey: r.boxPublicKey, secretKey: r.boxSecretKey }, r.did);
      expect(opened).toEqual({
        isFinal: true,
        senderDID: s.did,
        recipientDID: r.did,
        payload: new Uint8Array([9, 8]),
      });
    });

    it('isolates layers across multiple hops and returns null for wrong keys or corrupted JSON', () => {
      const s = createIdentity();
      const h1 = createIdentity();
      const h2 = createIdentity();
      const r = createIdentity();

      const pkt = buildOnionPacket(new TextEncoder().encode('secret'), [h1.did, h2.did, r.did], s);
      expect(unwrapOnionLayer(new TextEncoder().encode('{bad'), { publicKey: h1.boxPublicKey, secretKey: h1.boxSecretKey })).toBeNull();
      expect(unwrapOnionLayer(pkt, { publicKey: h2.boxPublicKey, secretKey: h2.boxSecretKey })).toBeNull();

      const l1 = unwrapOnionLayer(pkt, { publicKey: h1.boxPublicKey, secretKey: h1.boxSecretKey });
      expect(l1 && !l1.isFinal ? l1.nextHop : null).toBe(h2.did);
      if (l1 && !l1.isFinal) {
        const l2 = unwrapOnionLayer(l1.nextPayload, { publicKey: h2.boxPublicKey, secretKey: h2.boxSecretKey });
        expect(l2 && !l2.isFinal ? l2.nextHop : null).toBe(r.did);
        if (l2 && !l2.isFinal) {
          const fin = unwrapOnionLayer(l2.nextPayload, { publicKey: r.boxPublicKey, secretKey: r.boxSecretKey });
          expect(fin?.isFinal).toBe(true);
        }
      }
    });
  });

  describe('PathDiscovery — All Methods', () => {
    it('createSignedRequest, verifyRequestCoreSignature, cache management & discovery edge cases', async () => {
      const seeker = createIdentity();
      const relay = createIdentity();
      const target = createIdentity();

      const forwardedReqs: any[] = [];
      const pdSeeker = new PathDiscovery(
        seeker,
        {
          getDirectNeighbors: () => [],
          sendDiscoveryRequest: async () => {},
          sendDiscoveryResponse: async () => {},
        },
        { pathCacheTtlMs: 1000, requestCacheTtlMs: 1000, discoveryTimeoutMs: 1 }
      );
      const pdRelay = new PathDiscovery(
        relay,
        {
          getDirectNeighbors: () => [
            { did: seeker.did, latencyMs: 10 },
            { did: target.did, latencyMs: 5 },
          ],
          sendDiscoveryRequest: async (_n, r) => {
            forwardedReqs.push(r);
          },
          sendDiscoveryResponse: async () => {},
        },
        { pathCacheTtlMs: 1000, requestCacheTtlMs: 1000, discoveryTimeoutMs: 1 }
      );

      expect(await pdSeeker.discoverPath(seeker.did)).toEqual([]);
      expect(await pdSeeker.discoverPath(target.did)).toBeNull();
      expect(pdSeeker.getRoutingTable().size).toBe(0);

      const req = pdSeeker.createSignedRequest(target.did, 1000);
      expect(pdSeeker.verifyRequestCoreSignature(req)).toBe(true);
      expect(pdSeeker.verifyRequestCoreSignature({ ...req, signature: 'bad' })).toBe(false);

      // Receive valid discovery request that finds target directly
      await pdRelay.receiveDiscoveryRequest(req, 1000);
      // Replay of same requestId is ignored
      await pdRelay.receiveDiscoveryRequest(req, 1100);
      // After requestCacheTtlMs expires, pruneSeenRequests cleans it
      await pdRelay.receiveDiscoveryRequest({ ...req, pathSoFar: [seeker.did, relay.did] }, 2500); // blocked by loop detection (relay already in pathSoFar)

      // Direct neighbor cache + invalidatePath + expiry
      const directPath = await pdRelay.discoverPath(target.did, 1000);
      expect(directPath).toEqual([target.did]);
      expect(pdRelay.getCachedPath(target.did, 1200)).toEqual([target.did]);
      expect(pdRelay.getCachedPath(target.did, 3000)).toBeNull();

      await pdRelay.discoverPath(target.did, 4000);
      expect(pdRelay.getRoutingTable().size).toBe(1);
      pdRelay.invalidatePath(target.did);
      expect(pdRelay.getRoutingTable().size).toBe(0);

      // receiveDiscoveryResponse rejects tampered signature
      pdSeeker.receiveDiscoveryResponse({
        requestId: req.requestId,
        path: [seeker.did, target.did],
        latency: 10,
        responderDID: relay.did,
        signature: 'bad',
      });
    });
  });

  describe('HopRouter — All Methods', () => {
    it('isLocalRecipient, signEnvelope, validateEnvelope, receiveEnvelope & getStats', async () => {
      const sender = createIdentity();
      const hop = createIdentity();
      const recipient = createIdentity();
      const delivered: string[] = [];

      const senderRouter = new HopRouter(sender, {
        forwardEnvelope: async () => {},
        onLocalDelivery: () => {},
      });
      const recipientRouter = new HopRouter(
        recipient,
        {
          forwardEnvelope: async () => {},
          onLocalDelivery: (id) => {
            delivered.push(id);
          },
        },
        500
      );

      expect(recipientRouter.isLocalRecipient(recipient.did)).toBe(true);
      expect(recipientRouter.isLocalRecipient(sender.did)).toBe(false);

      const payload = buildOnionPacket(new TextEncoder().encode('hello'), [recipient.did], sender);
      const env = senderRouter.signEnvelope({
        messageId: 'm-1',
        senderId: 'onion-sealed',
        recipientId: recipient.did,
        hopPath: [recipient.did],
        ttl: 3,
        timestamp: new Date().toISOString(),
        payload,
        payloadSize: payload.length,
      });

      expect(recipientRouter.validateEnvelope(env)).toBe(true);
      expect(recipientRouter.validateEnvelope({ ...env, messageId: '' })).toBe(false);
      expect(recipientRouter.validateEnvelope({ ...env, ttl: 0 })).toBe(false);
      expect(recipientRouter.validateEnvelope({ ...env, signature: '' })).toBe(false);
      expect(recipientRouter.validateEnvelope({ ...env, signature: 'bad' })).toBe(false);
      expect(recipientRouter.validateEnvelope({ ...env, timestamp: 'not-a-date' })).toBe(false);
      expect(
        recipientRouter.validateEnvelope({
          ...env,
          timestamp: new Date(Date.now() + 600_000).toISOString(),
        })
      ).toBe(false);

      const t0 = Date.now();
      expect(await recipientRouter.receiveEnvelope(env, t0)).toBe('delivered');
      expect(await recipientRouter.receiveEnvelope(env, t0 + 100)).toBe('dropped'); // replay
      expect(await recipientRouter.receiveEnvelope(env, t0 + 700)).toBe('dropped'); // timestamp older than replayWindowMs rejected
      const freshEnv = senderRouter.signEnvelope({
        messageId: 'm-2',
        senderId: 'onion-sealed',
        recipientId: recipient.did,
        hopPath: [recipient.did],
        ttl: 3,
        timestamp: new Date(t0 + 700).toISOString(),
        payload,
        payloadSize: payload.length,
      });
      expect(await recipientRouter.receiveEnvelope(freshEnv, t0 + 700)).toBe('delivered');
      expect(recipientRouter.getStats()).toEqual({ forwarded: 0, delivered: 2 });

      // Intermediate hop drops when ttl reaches 0 on forward
      const hopRouter = new HopRouter(hop, {
        forwardEnvelope: async () => {},
        onLocalDelivery: () => {},
      });
      const multiPkt = buildOnionPacket(new TextEncoder().encode('hi'), [hop.did, recipient.did], sender);
      const ttl1Env = senderRouter.signEnvelope({
        messageId: 'm-ttl1',
        senderId: 'onion-sealed',
        recipientId: recipient.did,
        hopPath: [hop.did, recipient.did],
        ttl: 1,
        timestamp: new Date().toISOString(),
        payload: multiPkt,
        payloadSize: multiPkt.length,
      });
      expect(await hopRouter.receiveEnvelope(ttl1Env)).toBe('dropped');
    });
  });

  describe('MessageStore — All Methods', () => {
    it('store, confirmDelivery, expireOld, retryPending, getPendingMessages & getPendingCount', async () => {
      const onFail = vi.fn();
      const store = new MessageStore({
        maxMessages: 2,
        maxMessageSize: 16,
        maxAgeMs: 1000,
        baseRetryIntervalMs: 100,
        maxRetryIntervalMs: 300,
        onDeliveryFailure: onFail,
      });

      expect(() => store.store('big', 'did:key:r', new Uint8Array(32))).toThrow(/size limit/i);

      store.store('a', 'did:key:r', new Uint8Array([1]), { nowMs: 1000, epidemicOptIn: true });
      store.store('b', 'did:key:r', new Uint8Array([2]), { nowMs: 1001 });
      store.store('c', 'did:key:r', new Uint8Array([3]), { nowMs: 1002 });
      // 'a' evicted by FIFO
      expect(store.getPendingCount()).toBe(2);
      expect(store.getPendingMessages().map((m) => m.messageId)).toEqual(['b', 'c']);

      // Backoff respected unless force=true
      expect((await store.retryPending(async () => true, { nowMs: 1010 })).delivered).toEqual([]);
      await store.retryPending(async () => false, { nowMs: 1200 });
      expect(store.getPendingMessages()[0].attempts).toBe(2);

      // confirmDelivery succeeds and fails gracefully on unknown ID
      expect(store.confirmDelivery('b')).toBe(true);
      expect(store.confirmDelivery('unknown')).toBe(false);

      // expireOld deletes expired messages and triggers callback
      expect(store.expireOld(5000)).toEqual(['c']);
      expect(onFail).toHaveBeenCalledTimes(1);
      expect(store.getPendingCount()).toBe(0);
    });
  });

  describe('MeshNode & VirtualMeshNetwork — All Methods', () => {
    it('exercises online/offline state, direct/multi-hop send, retryQueuedMessages, and network disconnect', async () => {
      const net = new VirtualMeshNetwork();
      const A: MeshNode = net.createNode(createIdentity());
      const B: MeshNode = net.createNode(createIdentity());
      const C: MeshNode = net.createNode(createIdentity());

      net.connect(A.identity.did, B.identity.did, 10);
      net.connect(B.identity.did, C.identity.did, 10);

      const receivedAtoB: string[] = [];
      B.onMessage((_s, p) => receivedAtoB.push(new TextDecoder().decode(p)));

      // Direct 1-hop delivery reports status 'delivered'
      const directRes = await A.send(new TextEncoder().encode('direct-to-B'), B.identity.did);
      expect(directRes.status).toBe('delivered');
      expect(receivedAtoB).toEqual(['direct-to-B']);

      // Multi-hop delivery A -> B -> C reports status 'forwarded'
      const receivedC: string[] = [];
      C.onMessage((_s, p) => receivedC.push(new TextDecoder().decode(p)));
      const fwdRes = await A.send(new TextEncoder().encode('multi-hop-C'), C.identity.did);
      expect(fwdRes.status).toBe('forwarded');
      expect(receivedC).toEqual(['multi-hop-C']);

      // Disconnect stops path and queues
      net.disconnect(B.identity.did, C.identity.did);
      A.pathDiscovery.invalidatePath(C.identity.did);
      const queuedRes = await A.send(new TextEncoder().encode('queued'), C.identity.did);
      expect(queuedRes.status).toBe('queued');
      expect(A.getNetworkStats().pendingStoreCount).toBe(1);

      // Offline node ignores requests/responses/envelopes and skips retry
      A.setOnline(false);
      expect(A.isOnline()).toBe(false);
      expect(await A.retryQueuedMessages()).toEqual([]);
      expect(await A.receiveEnvelope(net.interceptedEnvelopes[0].envelope)).toBe('dropped');
      await A.receiveDiscoveryRequest(A.pathDiscovery.createSignedRequest(C.identity.did));
      A.receiveDiscoveryResponse({
        requestId: 'x',
        path: [],
        latency: 0,
        responderDID: B.identity.did,
        signature: 's',
      });

      // Reconnect & come back online -> retry flushes queued message
      A.setOnline(true);
      net.connect(B.identity.did, C.identity.did, 10);
      const flushed = await A.retryQueuedMessages();
      expect(flushed).toEqual([queuedRes.messageId]);
      expect(receivedC).toEqual(['multi-hop-C', 'queued']);
    });
  });
});
