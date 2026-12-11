/**
 * PlayDateTech — M-of-N Social Key Recovery (Shamir Secret Sharing over GF(256))
 *
 * Splits a 32-byte PlayDateIdentity root seed into `totalShares` cryptographic
 * shares over finite field GF(2^8) (polynomial 0x11b) so any `threshold`
 * trusted guardians can reconstruct the exact original did:key offline.
 */

import nacl from 'tweetnacl';
import naclUtil from 'tweetnacl-util';
import { openSealedBox, sealBox, signObject, verifyObjectWithDID, type SealedBoxPayload } from './encryption.js';
import { createIdentity, didToBoxPublicKey, isValidDID, type PlayDateIdentity } from './identity.js';

const { decodeBase64, encodeBase64 } = naclUtil;

export interface ShamirShare {
  index: number; // 1..255
  dataBase64: string;
}

export interface GuardianWrappedShare {
  guardianDID: string;
  index: number;
  sealedShare: SealedBoxPayload;
  shareHash?: string; // SHA-512 base64 commitment to detect dishonest guardians
}

export interface SocialRecoveryBundle {
  version: '1.0';
  ownerDID: string;
  threshold: number;
  totalShares: number;
  shares: GuardianWrappedShare[];
  createdAt: string;
  signature: string;
}

function gfAdd(a: number, b: number): number {
  return a ^ b;
}

function gfMul(a: number, b: number): number {
  let res = 0;
  let aa = a & 0xff;
  let bb = b & 0xff;
  for (let i = 0; i < 8; i++) {
    if (bb & 1) res ^= aa;
    const carry = aa & 0x80;
    aa = (aa << 1) & 0xff;
    if (carry) aa ^= 0x1b;
    bb >>= 1;
  }
  return res;
}

function gfPow(base: number, exp: number): number {
  let result = 1;
  let b = base & 0xff;
  let e = exp;
  while (e > 0) {
    if (e & 1) result = gfMul(result, b);
    b = gfMul(b, b);
    e >>= 1;
  }
  return result;
}

function gfInv(a: number): number {
  if ((a & 0xff) === 0) throw new Error('Division by zero in GF(256)');
  return gfPow(a, 254);
}

/**
 * Split arbitrary secret bytes into M-of-N Shamir shares over GF(256).
 */
export function splitSecretShamir(
  secret: Uint8Array,
  totalShares: number,
  threshold: number
): ShamirShare[] {
  if (secret.length === 0) throw new Error('Secret must not be empty');
  if (!Number.isInteger(totalShares) || !Number.isInteger(threshold)) {
    throw new Error('totalShares and threshold must be integers');
  }
  if (threshold < 2 || totalShares < threshold || totalShares > 255) {
    throw new Error('Require 2 <= threshold <= totalShares <= 255');
  }

  const outBuffers = Array.from({ length: totalShares }, () => new Uint8Array(secret.length));

  for (let byteIdx = 0; byteIdx < secret.length; byteIdx++) {
    const coeffs = new Uint8Array(threshold);
    coeffs[0] = secret[byteIdx];
    const rand = nacl.randomBytes(threshold - 1);
    coeffs.set(rand, 1);

    for (let shareIdx = 0; shareIdx < totalShares; shareIdx++) {
      const x = shareIdx + 1;
      let y = 0;
      for (let d = threshold - 1; d >= 0; d--) {
        y = gfAdd(gfMul(y, x), coeffs[d]);
      }
      outBuffers[shareIdx][byteIdx] = y;
    }
  }

  return outBuffers.map((buf, idx) => ({
    index: idx + 1,
    dataBase64: encodeBase64(buf),
  }));
}

/**
 * Reconstruct the original secret from at least `threshold` distinct Shamir shares using Lagrange interpolation at x=0.
 */
export function combineSharesShamir(shares: ShamirShare[]): Uint8Array {
  if (shares.length < 2) throw new Error('At least 2 shares required');

  const decoded = shares.map((s) => ({
    x: s.index,
    data: decodeBase64(s.dataBase64),
  }));
  const len = decoded[0].data.length;
  if (len === 0) throw new Error('Share data must not be empty');
  const seenX = new Set<number>();

  for (const item of decoded) {
    if (!Number.isInteger(item.x) || item.x < 1 || item.x > 255 || seenX.has(item.x)) {
      throw new Error(`Invalid or duplicate share index: ${item.x}`);
    }
    if (item.data.length !== len) {
      throw new Error('Mismatched share lengths');
    }
    seenX.add(item.x);
  }

  const secret = new Uint8Array(len);
  for (let byteIdx = 0; byteIdx < len; byteIdx++) {
    let acc = 0;
    for (let i = 0; i < decoded.length; i++) {
      const xi = decoded[i].x;
      const yi = decoded[i].data[byteIdx];
      let num = 1;
      let den = 1;
      for (let j = 0; j < decoded.length; j++) {
        if (i === j) continue;
        const xj = decoded[j].x;
        num = gfMul(num, xj); // (0 ^ xj) = xj
        den = gfMul(den, gfAdd(xi, xj));
      }
      const basis = gfMul(num, gfInv(den));
      acc = gfAdd(acc, gfMul(yi, basis));
    }
    secret[byteIdx] = acc;
  }

  return secret;
}

/**
 * Create a DID-signed M-of-N Social Recovery bundle sealing each share to a trusted guardian DID.
 */
export function createSocialRecoveryBundle(
  owner: PlayDateIdentity,
  guardianDIDs: string[],
  threshold: number
): SocialRecoveryBundle {
  const uniqueGuardians = Array.from(new Set(guardianDIDs));
  for (const did of uniqueGuardians) {
    if (!isValidDID(did)) throw new Error(`Invalid guardian DID: ${did}`);
  }
  const seed32 = owner.edSecretKey.slice(0, 32);
  const rawShares = splitSecretShamir(seed32, uniqueGuardians.length, threshold);

  const wrapped: GuardianWrappedShare[] = rawShares.map((share, idx) => ({
    guardianDID: uniqueGuardians[idx],
    index: share.index,
    shareHash: encodeBase64(nacl.hash(decodeBase64(share.dataBase64))),
    sealedShare: sealBox(
      new TextEncoder().encode(JSON.stringify(share)),
      didToBoxPublicKey(uniqueGuardians[idx])
    ),
  }));

  const unsigned = {
    version: '1.0' as const,
    ownerDID: owner.did,
    threshold,
    totalShares: uniqueGuardians.length,
    shares: wrapped,
    createdAt: new Date().toISOString(),
  };

  return {
    ...unsigned,
    signature: signObject(unsigned, owner.edSecretKey),
  };
}

export function verifySocialRecoveryBundle(bundle: SocialRecoveryBundle): boolean {
  if (!bundle || !isValidDID(bundle.ownerDID)) return false;
  const { signature, ...unsigned } = bundle;
  return verifyObjectWithDID(unsigned, signature, bundle.ownerDID);
}

/**
 * Guardian unwraps their sealed share from the recovery bundle.
 */
export function unwrapGuardianShare(
  bundle: SocialRecoveryBundle,
  guardian: PlayDateIdentity
): ShamirShare | null {
  if (!verifySocialRecoveryBundle(bundle)) return null;
  const entry = bundle.shares.find((s) => s.guardianDID === guardian.did);
  if (!entry) return null;
  const opened = openSealedBox(entry.sealedShare, guardian.boxSecretKey);
  if (!opened) return null;
  try {
    const parsed = JSON.parse(new TextDecoder().decode(opened)) as ShamirShare;
    if (parsed.index !== entry.index || typeof parsed.dataBase64 !== 'string') {
      return null;
    }
    return parsed;
  } catch {
    return null;
  }
}

/**
 * Verify an unwrapped guardian share against the bundle's signed share commitment hash.
 */
export function verifyGuardianShare(bundle: SocialRecoveryBundle, share: ShamirShare): boolean {
  if (!verifySocialRecoveryBundle(bundle)) return false;
  const entry = bundle.shares.find((s) => s.index === share.index);
  if (!entry) return false;
  if (!entry.shareHash) return true;
  try {
    return encodeBase64(nacl.hash(decodeBase64(share.dataBase64))) === entry.shareHash;
  } catch {
    return false;
  }
}

/**
 * Recover the exact original PlayDateIdentity from M unwrapped guardian shares.
 */
export function recoverIdentityFromShares(
  bundle: SocialRecoveryBundle,
  shares: ShamirShare[]
): PlayDateIdentity {
  if (!verifySocialRecoveryBundle(bundle)) {
    throw new Error('Invalid recovery bundle signature');
  }
  const uniqueByIndex = new Map<number, ShamirShare>();
  for (const s of shares) {
    if (!uniqueByIndex.has(s.index)) {
      uniqueByIndex.set(s.index, s);
    }
  }
  const distinct = Array.from(uniqueByIndex.values());
  if (distinct.length < bundle.threshold) {
    throw new Error(`Need at least ${bundle.threshold} guardian shares to recover`);
  }
  const validShares = distinct.filter((s) => verifyGuardianShare(bundle, s));
  const toCombine = validShares.length >= bundle.threshold ? validShares : distinct;
  const seed = combineSharesShamir(toCombine.slice(0, bundle.threshold));
  const recovered = createIdentity(seed);
  if (recovered.did !== bundle.ownerDID) {
    throw new Error('Recovered DID does not match ownerDID');
  }
  return recovered;
}
