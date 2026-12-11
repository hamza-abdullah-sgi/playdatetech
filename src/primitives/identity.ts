/**
 * PlayDateTech Primitive 01 — Decentralized Identifier (W3C DID 1.0 / did:key / Ed25519)
 *
 * Generates cryptographic identities entirely on the user's device:
 * - Ed25519 signing keypair -> W3C did:key:z6Mk... (multicodec 0xed01 + base58btc)
 * - Deterministic X25519 box keypair derived via RFC 7748 birational map
 * - Key rotation proofs signed by the previous identity
 */

import nacl from 'tweetnacl';
import naclUtil from 'tweetnacl-util';
const { encodeBase64, decodeBase64 } = naclUtil;
import bs58 from 'bs58';

function u8(b: Uint8Array): Uint8Array {
  return b instanceof Uint8Array ? b : new Uint8Array(b);
}

// Multicodec prefix for Ed25519 public key (0xed, 0x01)
const ED25519_MULTICODEC_PREFIX = new Uint8Array([0xed, 0x01]);

// Field prime p = 2^255 - 19 for Curve25519 / Edwards25519 birational map
const P = (1n << 255n) - 19n;

function mod(a: bigint, m: bigint = P): bigint {
  const r = a % m;
  return r >= 0n ? r : r + m;
}

function modPow(base: bigint, exp: bigint, m: bigint = P): bigint {
  let result = 1n;
  let b = mod(base, m);
  let e = exp;
  while (e > 0n) {
    if (e & 1n) result = (result * b) % m;
    b = (b * b) % m;
    e >>= 1n;
  }
  return result;
}

function modInv(a: bigint): bigint {
  return modPow(a, P - 2n, P);
}

function bytesToBigIntLE(bytes: Uint8Array): bigint {
  let result = 0n;
  for (let i = bytes.length - 1; i >= 0; i--) {
    result = (result << 8n) + BigInt(bytes[i]);
  }
  return result;
}

function bigIntToBytesLE(n: bigint, length = 32): Uint8Array {
  const out = new Uint8Array(length);
  let v = mod(n, P);
  for (let i = 0; i < length; i++) {
    out[i] = Number(v & 0xffn);
    v >>= 8n;
  }
  return out;
}

/**
 * Convert an Ed25519 public key (32 bytes) to an X25519 public key (32 bytes)
 * using the birational map u = (1 + y) / (1 - y) mod (2^255 - 19).
 * Rejects degenerate/low-order points (y = 1 or u = 0).
 */
export function ed25519PublicToX25519(edPublicKey: Uint8Array): Uint8Array {
  if (edPublicKey.length !== 32) {
    throw new Error('Ed25519 public key must be 32 bytes');
  }
  const yBytes = new Uint8Array(edPublicKey);
  yBytes[31] &= 0x7f; // clear sign bit of x
  const y = bytesToBigIntLE(yBytes);
  if (y >= P || y === 1n) {
    throw new Error('Invalid Ed25519 public key: degenerate curve point');
  }
  const numerator = mod(1n + y);
  const denominator = mod(1n - y);
  const u = mod(numerator * modInv(denominator));
  if (u === 0n) {
    throw new Error('Invalid Ed25519 public key: low-order X25519 point');
  }
  return bigIntToBytesLE(u, 32);
}

// Precomputed HSalsa20(0^32, 0^16) produced by nacl.box.before whenever Curve25519 scalarMult outputs 0^32
const LOW_ORDER_SHARED_KEY = nacl.box.before(new Uint8Array(32), new Uint8Array(32));

/**
 * Compute X25519 shared key via nacl.box.before() in a single scalar multiplication,
 * rejecting any low-order / non-contributory public key whose raw Curve25519 output is 0^32.
 */
export function safeX25519Before(remoteBoxPublicKey: Uint8Array, localBoxSecretKey: Uint8Array): Uint8Array | null {
  const pk = u8(remoteBoxPublicKey);
  const sk = u8(localBoxSecretKey);
  if (pk.length !== nacl.box.publicKeyLength || sk.length !== nacl.box.secretKeyLength) {
    return null;
  }
  const shared = nacl.box.before(pk, sk);
  if (bytesEqual(shared, LOW_ORDER_SHARED_KEY)) {
    shared.fill(0);
    return null;
  }
  return shared;
}

function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a[i] ^ b[i];
  }
  return diff === 0;
}

/**
 * Convert an Ed25519 secret key (32-byte seed or 64-byte expanded key) to an X25519 secret key.
 */
export function ed25519SecretToX25519(edSecretKey: Uint8Array): Uint8Array {
  if (edSecretKey.length !== 32 && edSecretKey.length !== 64) {
    throw new Error('Ed25519 secret key must be 32 or 64 bytes');
  }
  const seed = edSecretKey.slice(0, 32);
  const hash = nacl.hash(seed); // SHA-512
  const sk = new Uint8Array(hash.slice(0, 32));
  sk[0] &= 248;
  sk[31] &= 127;
  sk[31] |= 64;
  return sk;
}

export interface BoxKeyPair {
  publicKey: Uint8Array;
  secretKey: Uint8Array;
}

export interface PlayDateIdentity {
  did: string;
  edPublicKey: Uint8Array;
  edSecretKey: Uint8Array;
  boxPublicKey: Uint8Array;
  boxSecretKey: Uint8Array;
  createdAt: string;
}

export interface ExportedIdentity {
  version: '1.0';
  did: string;
  edPublicKey: string;
  edSecretKey: string;
  boxPublicKey: string;
  boxSecretKey: string;
  createdAt: string;
}

export interface KeyRotationProof {
  previousDID: string;
  newDID: string;
  timestamp: string;
  previousSignature: string;
  newSignature: string;
}

/**
 * Encode a 32-byte Ed25519 public key into a W3C did:key:z... string.
 */
export function publicKeyToDID(edPublicKey: Uint8Array): string {
  if (edPublicKey.length !== 32) {
    throw new Error('Ed25519 public key must be 32 bytes');
  }
  const multicodec = new Uint8Array(ED25519_MULTICODEC_PREFIX.length + edPublicKey.length);
  multicodec.set(ED25519_MULTICODEC_PREFIX, 0);
  multicodec.set(edPublicKey, ED25519_MULTICODEC_PREFIX.length);
  return `did:key:z${bs58.encode(multicodec)}`;
}

/**
 * Extract the 32-byte Ed25519 public key from a W3C did:key:z... string.
 */
export function didToPublicKey(did: string): Uint8Array {
  if (!did.startsWith('did:key:z')) {
    throw new Error(`Invalid did:key format: ${did}`);
  }
  const decoded = bs58.decode(did.slice('did:key:z'.length));
  if (
    decoded.length !== 34 ||
    decoded[0] !== ED25519_MULTICODEC_PREFIX[0] ||
    decoded[1] !== ED25519_MULTICODEC_PREFIX[1]
  ) {
    throw new Error(`Unsupported or malformed Ed25519 did:key: ${did}`);
  }
  return decoded.slice(2);
}

/**
 * Derive a recipient's X25519 encryption public key directly from their did:key.
 */
export function didToBoxPublicKey(did: string): Uint8Array {
  return ed25519PublicToX25519(didToPublicKey(did));
}

/**
 * Validate whether a string is a syntactically valid Ed25519 did:key.
 */
export function isValidDID(did: string): boolean {
  try {
    didToPublicKey(did);
    return true;
  } catch {
    return false;
  }
}

/**
 * Generate a new PlayDateTech cryptographic identity (optionally from a deterministic 32-byte seed).
 */
export function createIdentity(seed?: Uint8Array): PlayDateIdentity {
  const keyPair = seed ? nacl.sign.keyPair.fromSeed(u8(seed)) : nacl.sign.keyPair();
  const boxSecretKey = ed25519SecretToX25519(keyPair.secretKey);
  const boxPair = nacl.box.keyPair.fromSecretKey(boxSecretKey);

  return {
    did: publicKeyToDID(keyPair.publicKey),
    edPublicKey: keyPair.publicKey,
    edSecretKey: keyPair.secretKey,
    boxPublicKey: boxPair.publicKey,
    boxSecretKey: boxPair.secretKey,
    createdAt: new Date().toISOString(),
  };
}

/**
 * Export an identity to a JSON-serializable object.
 */
export function exportIdentity(identity: PlayDateIdentity): ExportedIdentity {
  return {
    version: '1.0',
    did: identity.did,
    edPublicKey: encodeBase64(identity.edPublicKey),
    edSecretKey: encodeBase64(identity.edSecretKey),
    boxPublicKey: encodeBase64(identity.boxPublicKey),
    boxSecretKey: encodeBase64(identity.boxSecretKey),
    createdAt: identity.createdAt,
  };
}

/**
 * Import an identity from its serialized form and verify complete DID, Ed25519, and X25519 key consistency.
 */
export function importIdentity(data: ExportedIdentity): PlayDateIdentity {
  const edPublicKey = decodeBase64(data.edPublicKey);
  const edSecretKey = decodeBase64(data.edSecretKey);
  const boxPublicKey = decodeBase64(data.boxPublicKey);
  const boxSecretKey = decodeBase64(data.boxSecretKey);

  const derivedDid = publicKeyToDID(edPublicKey);
  if (derivedDid !== data.did) {
    throw new Error('Identity integrity check failed: DID does not match Ed25519 public key');
  }
  if (edSecretKey.length !== 64 || boxPublicKey.length !== 32 || boxSecretKey.length !== 32) {
    throw new Error('Identity integrity check failed: invalid key lengths');
  }
  const expectedEdPair = nacl.sign.keyPair.fromSeed(edSecretKey.slice(0, 32));
  if (!bytesEqual(expectedEdPair.publicKey, edPublicKey) || !bytesEqual(expectedEdPair.secretKey, edSecretKey)) {
    throw new Error('Identity integrity check failed: Ed25519 secret key does not match public key');
  }
  const expectedBoxSecret = ed25519SecretToX25519(edSecretKey);
  const expectedBoxPublic = nacl.box.keyPair.fromSecretKey(expectedBoxSecret).publicKey;
  if (!bytesEqual(expectedBoxSecret, boxSecretKey) || !bytesEqual(expectedBoxPublic, boxPublicKey)) {
    throw new Error('Identity integrity check failed: X25519 box keys do not match Ed25519 identity');
  }

  return {
    did: data.did,
    edPublicKey,
    edSecretKey,
    boxPublicKey,
    boxSecretKey,
    createdAt: data.createdAt,
  };
}

/**
 * Create a signed key rotation proof linking a previous DID to a newly generated DID.
 */
export function createKeyRotationProof(
  previous: PlayDateIdentity,
  next: PlayDateIdentity
): KeyRotationProof {
  if (previous.did === next.did) {
    throw new Error('Key rotation requires a distinct new DID');
  }
  const timestamp = new Date().toISOString();
  const payload = u8(
    new TextEncoder().encode(
      JSON.stringify({
        domain: 'pdt-key-rotation-v1',
        newDID: next.did,
        previousDID: previous.did,
        timestamp,
      })
    )
  );
  const previousSignature = encodeBase64(nacl.sign.detached(payload, u8(previous.edSecretKey)));
  const newSignature = encodeBase64(nacl.sign.detached(payload, u8(next.edSecretKey)));
  return {
    previousDID: previous.did,
    newDID: next.did,
    timestamp,
    previousSignature,
    newSignature,
  };
}

/**
 * Verify a key rotation proof using only the two public DIDs.
 */
export function verifyKeyRotationProof(proof: KeyRotationProof): boolean {
  try {
    if (!proof || proof.previousDID === proof.newDID) {
      return false;
    }
    if (Number.isNaN(new Date(proof.timestamp).getTime())) {
      return false;
    }
    const prevPub = didToPublicKey(proof.previousDID);
    const nextPub = didToPublicKey(proof.newDID);
    const payload = u8(
      new TextEncoder().encode(
        JSON.stringify({
          domain: 'pdt-key-rotation-v1',
          newDID: proof.newDID,
          previousDID: proof.previousDID,
          timestamp: proof.timestamp,
        })
      )
    );
    const prevValid = nacl.sign.detached.verify(
      payload,
      u8(decodeBase64(proof.previousSignature)),
      u8(prevPub)
    );
    const nextValid = nacl.sign.detached.verify(
      payload,
      u8(decodeBase64(proof.newSignature)),
      u8(nextPub)
    );
    return prevValid && nextValid;
  } catch {
    return false;
  }
}
