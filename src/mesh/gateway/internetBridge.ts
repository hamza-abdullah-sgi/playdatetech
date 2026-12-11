/**
 * PlayDateTech Full Mesh Layer 6 — Internet Bridge & Signed Content Cache
 *
 * Runs on voluntary gateway devices:
 * - Forwards mesh-originated requests to internet destinations without seeing E2E content
 * - Caches frequently accessed internet content signed by the gateway's DID so
 *   mesh devices can verify content integrity offline.
 */

import naclUtil from 'tweetnacl-util';
const { encodeBase64, decodeBase64 } = naclUtil;
import { signObject, verifyObjectWithDID } from '../../primitives/encryption.js';
import type { PlayDateIdentity } from '../../primitives/identity.js';

export interface SignedCachedContent {
  url: string;
  contentType: string;
  bodyBase64: string;
  cachedAt: string;
  gatewayDID: string;
  signature: string;
}

export interface InternetForwarder {
  forward(destinationUrl: string, payload: Uint8Array): Promise<Uint8Array>;
}

export function verifySignedCachedContent(item: SignedCachedContent): boolean {
  const { signature, ...unsigned } = item;
  return verifyObjectWithDID(unsigned, signature, item.gatewayDID);
}

export class InternetBridge {
  private identity: PlayDateIdentity;
  private forwarder: InternetForwarder;
  private cache = new Map<string, SignedCachedContent>();
  private maxCacheEntries: number;
  private cacheTtlMs: number;

  constructor(
    identity: PlayDateIdentity,
    forwarder: InternetForwarder,
    options: { maxCacheEntries?: number; cacheTtlMs?: number } = {}
  ) {
    this.identity = identity;
    this.forwarder = forwarder;
    this.maxCacheEntries = options.maxCacheEntries ?? 200;
    this.cacheTtlMs = options.cacheTtlMs ?? 3_600_000;
  }

  /**
   * Forward an opaque (end-to-end encrypted) payload to an internet destination.
   */
  async forwardToInternet(destinationUrl: string, opaquePayload: Uint8Array): Promise<Uint8Array> {
    return this.forwarder.forward(destinationUrl, opaquePayload);
  }

  /**
   * Cache internet content locally with the gateway's Ed25519 DID signature.
   */
  cacheContent(url: string, body: Uint8Array, contentType: string = 'application/octet-stream'): SignedCachedContent {
    while (this.cache.size >= this.maxCacheEntries) {
      this.cache.delete(this.cache.keys().next().value!);
    }
    const unsigned = {
      url,
      contentType,
      bodyBase64: encodeBase64(body),
      cachedAt: new Date().toISOString(),
      gatewayDID: this.identity.did,
    };
    const signed: SignedCachedContent = {
      ...unsigned,
      signature: signObject(unsigned, this.identity.edSecretKey),
    };
    this.cache.set(url, signed);
    return signed;
  }

  getCachedContent(url: string, nowMs: number = Date.now()): { item: SignedCachedContent; body: Uint8Array } | null {
    const item = this.cache.get(url);
    if (!item || !verifySignedCachedContent(item)) return null;
    const cachedMs = new Date(item.cachedAt).getTime();
    if (Number.isNaN(cachedMs) || nowMs - cachedMs > this.cacheTtlMs) {
      this.cache.delete(url);
      return null;
    }
    return { item, body: decodeBase64(item.bodyBase64) };
  }
}
