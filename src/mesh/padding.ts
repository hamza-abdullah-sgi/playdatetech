/**
 * PlayDateTech — Uniform Fixed-Bucket Packet Padding
 *
 * Pads encrypted or onion payloads up to standard bucket boundaries
 * (256, 1024, 4096, 16384, 49152 bytes) so intermediate relays cannot
 * correlate message type (chat vs ACK vs CRDT delta) from ciphertext length.
 */

import nacl from 'tweetnacl';

export const PADDING_BUCKETS = [256, 1024, 4096, 16_384, 49_152] as const;
const MAGIC_0 = 0x50; // 'P'
const MAGIC_1 = 0x44; // 'D'
const HEADER_BYTES = 6; // 2 magic bytes + 4-byte uint32BE payload length

export function selectPaddingBucket(rawLength: number): number {
  const needed = rawLength + HEADER_BYTES;
  for (const bucket of PADDING_BUCKETS) {
    if (needed <= bucket) return bucket;
  }
  return needed;
}

/**
 * Pad plaintext bytes up to the smallest enclosing standard bucket size using random filler.
 */
export function padToBucket(payload: Uint8Array): Uint8Array {
  const targetSize = selectPaddingBucket(payload.length);
  const out = new Uint8Array(targetSize);
  out[0] = MAGIC_0;
  out[1] = MAGIC_1;
  const view = new DataView(out.buffer);
  view.setUint32(2, payload.length, false);
  out.set(payload, HEADER_BYTES);

  const fillerLen = targetSize - (HEADER_BYTES + payload.length);
  if (fillerLen > 0) {
    out.set(nacl.randomBytes(fillerLen), HEADER_BYTES + payload.length);
  }
  return out;
}

/**
 * Recover the original payload from a padded bucket frame, or null if malformed.
 */
export function unpadFromBucket(padded: Uint8Array): Uint8Array | null {
  if (padded.length < HEADER_BYTES) return null;
  if (padded[0] !== MAGIC_0 || padded[1] !== MAGIC_1) return null;
  const view = new DataView(padded.buffer, padded.byteOffset, padded.byteLength);
  const len = view.getUint32(2, false);
  if (len > padded.length - HEADER_BYTES) return null;
  return padded.slice(HEADER_BYTES, HEADER_BYTES + len);
}
