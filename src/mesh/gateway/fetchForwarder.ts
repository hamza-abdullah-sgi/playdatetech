/**
 * PlayDateTech Full Mesh Layer 6 — Fetch-Based Internet Forwarder
 *
 * Concrete policy-bounded InternetForwarder using global `fetch` (Node 18+ & browsers),
 * enforcing HTTP/HTTPS schemes, SSRF private/loopback/metadata IP blocking,
 * `redirect: 'error'` (no allowlist bypass via 3xx redirects), optional origin allowlists,
 * timeouts, and streaming response byte caps (prevents OOM before allocation).
 */

import type { InternetForwarder } from './internetBridge.js';

export type FetchLike = (input: string | URL, init?: RequestInit) => Promise<Response>;

export interface FetchForwarderOptions {
  allowedOrigins?: string[];
  allowPrivateNetworks?: boolean;
  timeoutMs?: number;
  maxResponseBytes?: number;
  method?: 'POST' | 'GET';
  fetchImpl?: FetchLike;
}

export function isPrivateOrLoopbackHost(hostname: string): boolean {
  const host = hostname.toLowerCase().replace(/^\[|\]$/g, '');
  if (
    host === 'localhost' ||
    host.endsWith('.localhost') ||
    host === '::1' ||
    host === '0:0:0:0:0:0:0:1' ||
    host.startsWith('fc') ||
    host.startsWith('fd') ||
    host.startsWith('fe80:') ||
    host.startsWith('::ffff:127.') ||
    host.startsWith('::ffff:10.') ||
    host.startsWith('::ffff:192.168.') ||
    host.startsWith('::ffff:169.254.')
  ) {
    return true;
  }

  const ipv4Match = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(host);
  if (ipv4Match) {
    const a = Number(ipv4Match[1]);
    const b = Number(ipv4Match[2]);
    if (
      a === 0 ||
      a === 10 ||
      a === 127 ||
      (a === 169 && b === 254) ||
      (a === 172 && b >= 16 && b <= 31) ||
      (a === 192 && b === 168)
    ) {
      return true;
    }
  }
  return false;
}

export class FetchInternetForwarder implements InternetForwarder {
  private allowedOrigins: Set<string> | null;
  private allowPrivateNetworks: boolean;
  private timeoutMs: number;
  private maxResponseBytes: number;
  private method: 'POST' | 'GET';
  private fetchImpl: FetchLike;

  constructor(options: FetchForwarderOptions = {}) {
    this.allowedOrigins = options.allowedOrigins ? new Set(options.allowedOrigins) : null;
    this.allowPrivateNetworks = options.allowPrivateNetworks ?? false;
    this.timeoutMs = options.timeoutMs ?? 10_000;
    this.maxResponseBytes = options.maxResponseBytes ?? 512 * 1024;
    this.method = options.method ?? 'POST';
    this.fetchImpl = options.fetchImpl ?? globalThis.fetch.bind(globalThis);
  }

  private async readBoundedBody(response: Response): Promise<Uint8Array> {
    const clHeader = response.headers?.get?.('content-length');
    if (clHeader) {
      const declared = Number(clHeader);
      if (Number.isFinite(declared) && declared > this.maxResponseBytes) {
        throw new Error(
          `Gateway response (${declared} bytes) exceeds limit (${this.maxResponseBytes} bytes)`
        );
      }
    }

    if (response.body && typeof response.body.getReader === 'function') {
      const reader = response.body.getReader();
      const chunks: Uint8Array[] = [];
      let total = 0;
      try {
        while (true) {
          const { done, value } = await reader.read();
          if (done) break;
          if (!value) continue;
          total += value.byteLength;
          if (total > this.maxResponseBytes) {
            await reader.cancel().catch(() => {});
            throw new Error(
              `Gateway response (${total} bytes) exceeds limit (${this.maxResponseBytes} bytes)`
            );
          }
          chunks.push(value);
        }
      } finally {
        reader.releaseLock();
      }
      const out = new Uint8Array(total);
      let offset = 0;
      for (const c of chunks) {
        out.set(c, offset);
        offset += c.byteLength;
      }
      return out;
    }

    const buf = new Uint8Array(await response.arrayBuffer());
    if (buf.length > this.maxResponseBytes) {
      throw new Error(
        `Gateway response (${buf.length} bytes) exceeds limit (${this.maxResponseBytes} bytes)`
      );
    }
    return buf;
  }

  async forward(destinationUrl: string, payload: Uint8Array): Promise<Uint8Array> {
    const parsed = new URL(destinationUrl);
    if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
      throw new Error(`Unsupported URL protocol: ${parsed.protocol}`);
    }
    if (!this.allowPrivateNetworks && isPrivateOrLoopbackHost(parsed.hostname)) {
      throw new Error(`Blocked private or loopback gateway target: ${parsed.hostname}`);
    }
    if (this.allowedOrigins && !this.allowedOrigins.has(parsed.origin)) {
      throw new Error(`Origin ${parsed.origin} is not in gateway allowlist`);
    }

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.timeoutMs);

    try {
      const response = await this.fetchImpl(destinationUrl, {
        method: this.method,
        body: this.method === 'POST' ? (payload as BodyInit) : undefined,
        redirect: 'error',
        signal: controller.signal,
      });

      if (response.status >= 300 && response.status < 400) {
        throw new Error(`Gateway redirects are disallowed (HTTP ${response.status})`);
      }

      if (!response.ok) {
        throw new Error(`Gateway upstream HTTP error: ${response.status}`);
      }

      return await this.readBoundedBody(response);
    } finally {
      clearTimeout(timer);
    }
  }
}
