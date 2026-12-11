/**
 * Internal Uint8Array UTF-8 serialization helper for extended CRDT snapshots.
 */
export function encodeUtf8(str: string): Uint8Array {
  return new TextEncoder().encode(str);
}

export function decodeUtf8(bytes: Uint8Array): string {
  return new TextDecoder().decode(bytes);
}
