/**
 * PlayDateTech Full Mesh Layer 5 — Sybil Defense (DID Proof of Work)
 *
 * Requires new mesh DID registrations to include a lightweight SHA-256
 * Proof-of-Work nonce (`sha256(did + nonce)` with `difficulty` leading hex zeros).
 */

import { signObject, verifyObjectWithDID } from '../../primitives/encryption.js';
import type { PlayDateIdentity } from '../../primitives/identity.js';

export const PROOF_OF_WORK_DIFFICULTY = 4;

export interface DIDRegistration {
  did: string;
  nonce: string;
  hash: string;
  timestamp: string;
  signature: string;
}

async function sha256Hex(input: string): Promise<string> {
  const digest = await globalThis.crypto.subtle.digest(
    'SHA-256',
    new TextEncoder().encode(input) as BufferSource
  );
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

/**
 * Compute a valid Proof-of-Work DIDRegistration for joining the mesh.
 */
export async function mineDIDRegistration(
  identity: PlayDateIdentity,
  difficulty: number = PROOF_OF_WORK_DIFFICULTY,
  options: { maxAttempts?: number } = {}
): Promise<DIDRegistration> {
  if (!Number.isInteger(difficulty) || difficulty < 1 || difficulty > 16) {
    throw new Error('PoW difficulty must be an integer between 1 and 16');
  }
  const prefix = '0'.repeat(difficulty);
  let counter = 0;
  let hash = '';
  let nonce = '';

  while (true) {
    if (options.maxAttempts !== undefined && counter >= options.maxAttempts) {
      throw new Error(`PoW mining exceeded maxAttempts (${options.maxAttempts})`);
    }
    nonce = counter.toString(36);
    hash = await sha256Hex(`${identity.did}${nonce}`);
    if (hash.startsWith(prefix)) {
      break;
    }
    counter += 1;
  }

  const unsigned = {
    did: identity.did,
    nonce,
    hash,
    timestamp: new Date().toISOString(),
  };

  return {
    ...unsigned,
    signature: signObject(unsigned, identity.edSecretKey),
  };
}

/**
 * Verify a DIDRegistration's Proof-of-Work hash and Ed25519 signature.
 */
export async function verifyDIDRegistration(
  reg: DIDRegistration,
  difficulty: number = PROOF_OF_WORK_DIFFICULTY
): Promise<boolean> {
  if (!Number.isInteger(difficulty) || difficulty < 1 || difficulty > 16) {
    return false;
  }
  const prefix = '0'.repeat(difficulty);
  if (!reg.hash.startsWith(prefix)) return false;

  const expectedHash = await sha256Hex(`${reg.did}${reg.nonce}`);
  if (expectedHash !== reg.hash) return false;

  const { signature, ...unsigned } = reg;
  return verifyObjectWithDID(unsigned, signature, reg.did);
}
