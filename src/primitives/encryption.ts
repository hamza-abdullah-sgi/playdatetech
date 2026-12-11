/**
 * PlayDateTech Primitive 03 — End-to-End Encryption & Digital Signatures
 *
 * - Authenticated asymmetric encryption: TweetNaCl XSalsa20-Poly1305 (X25519)
 * - Ephemeral sealed-box encryption (for anonymous/onion layers)
 * - Detached Ed25519 signatures verifiable directly from a W3C did:key
 */

import nacl from 'tweetnacl';
import naclUtil from 'tweetnacl-util';
const { encodeBase64, decodeBase64 } = naclUtil;
import { didToPublicKey, didToBoxPublicKey, safeX25519Before } from './identity.js';

function u8(b: Uint8Array): Uint8Array {
  return b instanceof Uint8Array ? b : new Uint8Array(b);
}

export interface EncryptedPayload {
  ciphertext: string; // base64
  nonce: string; // base64
}

export interface SealedBoxPayload {
  ephemeralPublicKey: string; // base64
  ciphertext: string; // base64
  nonce: string; // base64
}

/**
 * Encrypt bytes for a recipient using sender's X25519 secret key and recipient's X25519 public key.
 */
export function encryptBytes(
  plaintext: Uint8Array,
  recipientBoxPublicKey: Uint8Array,
  senderBoxSecretKey: Uint8Array
): EncryptedPayload {
  const sharedKey = safeX25519Before(recipientBoxPublicKey, senderBoxSecretKey);
  if (!sharedKey) {
    throw new Error('Invalid or low-order X25519 key');
  }
  const nonce = nacl.randomBytes(nacl.box.nonceLength);
  const encrypted = nacl.box.after(u8(plaintext), nonce, sharedKey);
  sharedKey.fill(0);
  return {
    ciphertext: encodeBase64(encrypted),
    nonce: encodeBase64(nonce),
  };
}

/**
 * Decrypt bytes from a sender using recipient's X25519 secret key and sender's X25519 public key.
 */
export function decryptBytes(
  payload: EncryptedPayload,
  senderBoxPublicKey: Uint8Array,
  recipientBoxSecretKey: Uint8Array
): Uint8Array | null {
  try {
    const sharedKey = safeX25519Before(senderBoxPublicKey, recipientBoxSecretKey);
    if (!sharedKey) return null;
    const ciphertext = decodeBase64(payload.ciphertext);
    const nonce = decodeBase64(payload.nonce);
    const opened = nacl.box.open.after(u8(ciphertext), u8(nonce), sharedKey);
    sharedKey.fill(0);
    return opened;
  } catch {
    return null;
  }
}

/**
 * Encrypt UTF-8 text for a recipient DID.
 */
export function encryptTextForDID(
  text: string,
  recipientDID: string,
  senderBoxSecretKey: Uint8Array
): EncryptedPayload {
  const recipientPub = didToBoxPublicKey(recipientDID);
  return encryptBytes(new TextEncoder().encode(text), recipientPub, senderBoxSecretKey);
}

/**
 * Decrypt UTF-8 text from a sender DID.
 */
export function decryptTextFromDID(
  payload: EncryptedPayload,
  senderDID: string,
  recipientBoxSecretKey: Uint8Array
): string | null {
  const senderPub = didToBoxPublicKey(senderDID);
  const decrypted = decryptBytes(payload, senderPub, recipientBoxSecretKey);
  return decrypted ? new TextDecoder().decode(decrypted) : null;
}

/**
 * Ephemeral sealed-box encryption: hides sender identity completely from the recipient/hop.
 */
export function sealBox(plaintext: Uint8Array, recipientBoxPublicKey: Uint8Array): SealedBoxPayload {
  const ephemeral = nacl.box.keyPair();
  const sharedKey = safeX25519Before(recipientBoxPublicKey, ephemeral.secretKey);
  if (!sharedKey) {
    ephemeral.secretKey.fill(0);
    throw new Error('Invalid or low-order recipient X25519 public key');
  }
  const nonce = nacl.randomBytes(nacl.box.nonceLength);
  const encrypted = nacl.box.after(u8(plaintext), nonce, sharedKey);
  sharedKey.fill(0);
  ephemeral.secretKey.fill(0);
  return {
    ephemeralPublicKey: encodeBase64(ephemeral.publicKey),
    ciphertext: encodeBase64(encrypted),
    nonce: encodeBase64(nonce),
  };
}

/**
 * Open an ephemeral sealed-box payload using the recipient's X25519 secret key.
 */
export function openSealedBox(
  payload: SealedBoxPayload,
  recipientBoxSecretKey: Uint8Array
): Uint8Array | null {
  try {
    const ephPub = decodeBase64(payload.ephemeralPublicKey);
    const sharedKey = safeX25519Before(ephPub, recipientBoxSecretKey);
    if (!sharedKey) return null;
    const ciphertext = decodeBase64(payload.ciphertext);
    const nonce = decodeBase64(payload.nonce);
    const opened = nacl.box.open.after(u8(ciphertext), u8(nonce), sharedKey);
    sharedKey.fill(0);
    return opened;
  } catch {
    return null;
  }
}

/**
 * Sign arbitrary bytes with an Ed25519 secret key, returning base64 signature.
 */
export function signBytes(data: Uint8Array, edSecretKey: Uint8Array): string {
  return encodeBase64(nacl.sign.detached(u8(data), u8(edSecretKey)));
}

/**
 * Verify a base64 Ed25519 signature against a signer's W3C did:key.
 */
export function verifyBytesWithDID(data: Uint8Array, signatureBase64: string, signerDID: string): boolean {
  try {
    const pubKey = didToPublicKey(signerDID);
    const sig = decodeBase64(signatureBase64);
    return nacl.sign.detached.verify(u8(data), u8(sig), u8(pubKey));
  } catch {
    return false;
  }
}

/**
 * Canonical JSON stringification (sorted keys, omitting undefined object properties)
 * for deterministic signing that survives JSON.stringify / JSON.parse round-trips.
 */
export function canonicalJson(value: unknown): string {
  if (value === null || value === undefined || typeof value !== 'object') {
    return value === undefined ? 'null' : JSON.stringify(value);
  }
  if (value instanceof Date) {
    return JSON.stringify(value.toISOString());
  }
  if (Array.isArray(value)) {
    return `[${value.map((v) => canonicalJson(v)).join(',')}]`;
  }
  const obj = value as Record<string, unknown>;
  const keys = Object.keys(obj)
    .filter((k) => obj[k] !== undefined)
    .sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalJson(obj[k])}`).join(',')}}`;
}

/**
 * Sign a JSON-serializable object deterministically with Ed25519.
 */
export function signObject(obj: unknown, edSecretKey: Uint8Array): string {
  const bytes = new TextEncoder().encode(canonicalJson(obj));
  return signBytes(bytes, edSecretKey);
}

/**
 * Verify a JSON-serializable object's signature against a signer's did:key.
 */
export function verifyObjectWithDID(obj: unknown, signatureBase64: string, signerDID: string): boolean {
  const bytes = new TextEncoder().encode(canonicalJson(obj));
  return verifyBytesWithDID(bytes, signatureBase64, signerDID);
}
