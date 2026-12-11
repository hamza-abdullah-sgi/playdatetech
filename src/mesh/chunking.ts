/**
 * PlayDateTech Multi-Hop Mesh Relay — Large Payload Chunking & Reassembly
 *
 * Splits payloads larger than the 64 KB MessageStore single-frame limit into
 * bounded, SHA-256-verified chunks (`48 KB` default) and reassembles them
 * cleanly on the recipient device.
 */

import naclUtil from 'tweetnacl-util';
const { decodeBase64, encodeBase64 } = naclUtil;

export const DEFAULT_CHUNK_SIZE_BYTES = 48_000;
export const MAX_CHUNK_SIZE_BYTES = 48_000; // Ensures base64 JSON chunk fits inside 64 KB MessageStore
export const MAX_CHUNKS_PER_TRANSFER = 1024;
const CHUNK_PREFIX = '__PDT_CHUNK_V1__:';

export interface PayloadChunkPacket {
  v: 1;
  transferId: string;
  index: number;
  total: number;
  fullSha256: string;
  dataBase64: string;
}

export async function sha256HexBytes(bytes: Uint8Array): Promise<string> {
  const digest = await globalThis.crypto.subtle.digest('SHA-256', bytes as BufferSource);
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

export async function splitPayloadIntoChunks(
  payload: Uint8Array,
  chunkSizeBytes: number = DEFAULT_CHUNK_SIZE_BYTES,
  transferId: string = globalThis.crypto.randomUUID()
): Promise<PayloadChunkPacket[]> {
  if (!Number.isInteger(chunkSizeBytes) || chunkSizeBytes <= 0 || chunkSizeBytes > MAX_CHUNK_SIZE_BYTES) {
    throw new Error(`chunkSizeBytes must be an integer between 1 and ${MAX_CHUNK_SIZE_BYTES} bytes`);
  }
  const fullSha256 = await sha256HexBytes(payload);
  const total = Math.max(1, Math.ceil(payload.length / chunkSizeBytes));
  if (total > MAX_CHUNKS_PER_TRANSFER) {
    throw new Error(`Payload exceeds maximum chunk count (${total} > ${MAX_CHUNKS_PER_TRANSFER})`);
  }
  const packets: PayloadChunkPacket[] = [];

  for (let index = 0; index < total; index++) {
    const start = index * chunkSizeBytes;
    const slice = payload.slice(start, start + chunkSizeBytes);
    packets.push({
      v: 1,
      transferId,
      index,
      total,
      fullSha256,
      dataBase64: encodeBase64(slice),
    });
  }
  return packets;
}

export function encodeChunkPacket(packet: PayloadChunkPacket): Uint8Array {
  return new TextEncoder().encode(`${CHUNK_PREFIX}${JSON.stringify(packet)}`);
}

export function decodeChunkPacket(bytes: Uint8Array): PayloadChunkPacket | null {
  try {
    const str = new TextDecoder().decode(bytes);
    if (!str.startsWith(CHUNK_PREFIX)) return null;
    const parsed = JSON.parse(str.slice(CHUNK_PREFIX.length)) as PayloadChunkPacket;
    if (
      parsed.v !== 1 ||
      typeof parsed.transferId !== 'string' ||
      !Number.isInteger(parsed.index) ||
      !Number.isInteger(parsed.total) ||
      typeof parsed.fullSha256 !== 'string' ||
      typeof parsed.dataBase64 !== 'string' ||
      parsed.total < 1 ||
      parsed.total > MAX_CHUNKS_PER_TRANSFER ||
      parsed.index < 0 ||
      parsed.index >= parsed.total
    ) {
      return null;
    }
    return parsed;
  } catch {
    return null;
  }
}

interface PendingTransfer {
  total: number;
  fullSha256: string;
  senderDID: string;
  chunks: Map<number, Uint8Array>;
  createdAt: number;
}

export class ChunkReassembler {
  private transfers = new Map<string, PendingTransfer>();
  private maxTransferAgeMs: number;
  private maxPendingTransfers: number;

  constructor(maxTransferAgeMs = 3_600_000, maxPendingTransfers = 100) {
    this.maxTransferAgeMs = maxTransferAgeMs;
    this.maxPendingTransfers = maxPendingTransfers;
  }

  async addChunk(
    senderDID: string,
    packet: PayloadChunkPacket,
    nowMs = Date.now()
  ): Promise<{ complete: boolean; transferId: string; payload?: Uint8Array; error?: string }> {
    this.pruneStale(nowMs);

    if (
      !Number.isInteger(packet.index) ||
      !Number.isInteger(packet.total) ||
      packet.total < 1 ||
      packet.total > MAX_CHUNKS_PER_TRANSFER ||
      packet.index < 0 ||
      packet.index >= packet.total
    ) {
      return { complete: false, transferId: packet.transferId, error: 'Invalid chunk index or total' };
    }

    let chunkBytes: Uint8Array;
    try {
      chunkBytes = decodeBase64(packet.dataBase64);
    } catch {
      return { complete: false, transferId: packet.transferId, error: 'Malformed base64 chunk payload' };
    }

    const key = `${senderDID}::${packet.transferId}`;
    let entry = this.transfers.get(key);
    if (!entry) {
      while (this.transfers.size >= this.maxPendingTransfers) {
        this.transfers.delete(this.transfers.keys().next().value!);
      }
      entry = {
        total: packet.total,
        fullSha256: packet.fullSha256,
        senderDID,
        chunks: new Map(),
        createdAt: nowMs,
      };
      this.transfers.set(key, entry);
    } else if (entry.total !== packet.total || entry.fullSha256 !== packet.fullSha256) {
      this.transfers.delete(key);
      return { complete: false, transferId: packet.transferId, error: 'Mismatched transfer metadata' };
    }

    entry.chunks.set(packet.index, chunkBytes);

    if (entry.chunks.size < entry.total) {
      return { complete: false, transferId: packet.transferId };
    }

    let totalLen = 0;
    const ordered: Uint8Array[] = [];
    for (let i = 0; i < entry.total; i++) {
      const part = entry.chunks.get(i)!;
      ordered.push(part);
      totalLen += part.length;
    }

    const assembled = new Uint8Array(totalLen);
    let offset = 0;
    for (const part of ordered) {
      assembled.set(part, offset);
      offset += part.length;
    }

    this.transfers.delete(key);
    const actualSha = await sha256HexBytes(assembled);
    if (actualSha !== entry.fullSha256) {
      return { complete: false, transferId: packet.transferId, error: 'SHA-256 checksum mismatch' };
    }

    return { complete: true, transferId: packet.transferId, payload: assembled };
  }

  getPendingCount(): number {
    return this.transfers.size;
  }

  private pruneStale(nowMs: number): void {
    for (const [key, entry] of this.transfers.entries()) {
      if (nowMs - entry.createdAt >= this.maxTransferAgeMs) {
        this.transfers.delete(key);
      }
    }
  }
}
