/**
 * PlayDateTech — W3C Verifiable Credentials (eIDAS 2.0 Aligned)
 *
 * Issues and verifies W3C Verifiable Credentials signed with Ed25519 did:key
 * identities without any central authority or server.
 */

import { canonicalJson, signObject, verifyObjectWithDID } from './encryption.js';
import { isValidDID, type PlayDateIdentity } from './identity.js';
import naclUtil from 'tweetnacl-util';
const { encodeBase64 } = naclUtil;
import nacl from 'tweetnacl';

export interface VerifiableCredentialProof {
  type: 'Ed25519Signature2020';
  created: string;
  verificationMethod: string;
  proofPurpose: 'assertionMethod';
  proofValue: string;
}

export interface VerifiableCredential<TSubject extends Record<string, unknown> = Record<string, unknown>> {
  '@context': string[];
  id: string;
  type: string[];
  issuer: string;
  issuanceDate: string;
  expirationDate?: string;
  credentialSubject: { id: string } & TSubject;
  proof: VerifiableCredentialProof;
}

export interface IssueCredentialOptions<TSubject extends Record<string, unknown>> {
  issuer: PlayDateIdentity;
  subjectDID: string;
  types?: string[];
  claims: TSubject;
  expiresInMs?: number;
}

/**
 * Issue a W3C Verifiable Credential signed by the issuer's did:key.
 */
export function issueVerifiableCredential<TSubject extends Record<string, unknown>>(
  options: IssueCredentialOptions<TSubject>
): VerifiableCredential<TSubject> {
  if (!isValidDID(options.subjectDID)) {
    throw new Error(`Invalid subject DID: ${options.subjectDID}`);
  }

  const now = new Date();
  const issuanceDate = now.toISOString();
  const expirationDate =
    options.expiresInMs !== undefined
      ? new Date(now.getTime() + options.expiresInMs).toISOString()
      : undefined;

  const unsigned = {
    '@context': ['https://www.w3.org/2018/credentials/v1'],
    id: `urn:uuid:${globalThis.crypto.randomUUID()}`,
    type: ['VerifiableCredential', ...(options.types ?? [])],
    issuer: options.issuer.did,
    issuanceDate,
    ...(expirationDate ? { expirationDate } : {}),
    credentialSubject: {
      id: options.subjectDID,
      ...options.claims,
    },
  };

  const proofOptions = {
    type: 'Ed25519Signature2020' as const,
    created: issuanceDate,
    verificationMethod: `${options.issuer.did}#key-1`,
    proofPurpose: 'assertionMethod' as const,
  };

  const proofValue = signObject({ ...unsigned, proofOptions }, options.issuer.edSecretKey);

  return {
    ...unsigned,
    proof: {
      ...proofOptions,
      proofValue,
    },
  };
}

export interface RevocationEntry {
  credentialId: string;
  issuer: string;
  revokedAt: string;
  reason?: string;
  signature: string;
}

export function createRevocationEntry(
  issuer: PlayDateIdentity,
  credentialId: string,
  reason?: string
): RevocationEntry {
  const unsigned = {
    credentialId,
    issuer: issuer.did,
    revokedAt: new Date().toISOString(),
    ...(reason !== undefined ? { reason } : {}),
  };
  return {
    ...unsigned,
    signature: signObject(unsigned, issuer.edSecretKey),
  };
}

export function verifyRevocationEntry(entry: RevocationEntry): boolean {
  if (!entry || !isValidDID(entry.issuer) || !entry.credentialId) return false;
  const { signature, ...unsigned } = entry;
  return verifyObjectWithDID(unsigned, signature, entry.issuer);
}

/**
 * Local/offline issuer-signed credential revocation store.
 * Composite-keyed by (issuer, credentialId) so an attacker cannot overwrite
 * a legitimate issuer's revocation entry to un-revoke a credential.
 */
export class RevocationRegistry {
  private entries = new Map<string, RevocationEntry>();

  private keyFor(issuer: string, credentialId: string): string {
    return `${issuer}\0${credentialId}`;
  }

  revoke(entry: RevocationEntry, expectedIssuerDID?: string): boolean {
    if (!verifyRevocationEntry(entry)) return false;
    if (expectedIssuerDID && entry.issuer !== expectedIssuerDID) return false;
    this.entries.set(this.keyFor(entry.issuer, entry.credentialId), entry);
    return true;
  }

  isRevoked(credentialId: string, issuerDID?: string): boolean {
    if (issuerDID) {
      return this.entries.has(this.keyFor(issuerDID, credentialId));
    }
    for (const entry of this.entries.values()) {
      if (entry.credentialId === credentialId) return true;
    }
    return false;
  }

  getEntry(credentialId: string, issuerDID?: string): RevocationEntry | undefined {
    if (issuerDID) {
      return this.entries.get(this.keyFor(issuerDID, credentialId));
    }
    for (const entry of this.entries.values()) {
      if (entry.credentialId === credentialId) return entry;
    }
    return undefined;
  }

  exportEntries(): RevocationEntry[] {
    return Array.from(this.entries.values());
  }

  importEntries(entries: RevocationEntry[]): number {
    let added = 0;
    for (const e of entries) {
      if (this.revoke(e)) added += 1;
    }
    return added;
  }
}

/**
 * Verify a W3C Verifiable Credential's signature (including proof metadata),
 * expiration, and optional revocation status without any server.
 */
export function verifyVerifiableCredential(
  vc: VerifiableCredential,
  nowMs: number = Date.now(),
  revocationRegistry?: RevocationRegistry
): { valid: boolean; reason?: string } {
  if (!isValidDID(vc.issuer)) {
    return { valid: false, reason: 'Invalid issuer DID' };
  }
  if (!isValidDID(vc.credentialSubject?.id)) {
    return { valid: false, reason: 'Invalid subject DID' };
  }
  if (vc.expirationDate !== undefined) {
    const expMs = new Date(vc.expirationDate).getTime();
    if (Number.isNaN(expMs) || expMs < nowMs) {
      return { valid: false, reason: 'Credential expired' };
    }
  }

  const { proof, ...unsigned } = vc;
  if (!proof?.proofValue) {
    return { valid: false, reason: 'Missing proof' };
  }

  const proofOptions = {
    type: proof.type,
    created: proof.created,
    verificationMethod: proof.verificationMethod,
    proofPurpose: proof.proofPurpose,
  };

  const sigValid =
    verifyObjectWithDID({ ...unsigned, proofOptions }, proof.proofValue, vc.issuer) ||
    verifyObjectWithDID(unsigned, proof.proofValue, vc.issuer);
  if (!sigValid) {
    return { valid: false, reason: 'Invalid issuer signature' };
  }

  if (revocationRegistry?.isRevoked(vc.id, vc.issuer)) {
    return { valid: false, reason: 'Credential revoked' };
  }

  return { valid: true };
}

export interface SelectiveCredential {
  rootVC: VerifiableCredential<{ claimCommitments: Record<string, string> }>;
  claims: Record<string, unknown>;
  salts: Record<string, string>;
}

export interface DisclosedCredential {
  rootVC: VerifiableCredential<{ claimCommitments: Record<string, string> }>;
  disclosedClaims: Record<string, { value: unknown; salt: string }>;
}

async function computeClaimCommitment(key: string, value: unknown, salt: string): Promise<string> {
  const payload = new TextEncoder().encode(canonicalJson([salt, key, value]));
  const digest = await globalThis.crypto.subtle.digest('SHA-256', payload as BufferSource);
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

/**
 * Issue a Selective-Disclosure Credential committing each claim via salted SHA-256 hashes.
 */
export async function issueSelectiveCredential(
  options: IssueCredentialOptions<Record<string, unknown>>
): Promise<SelectiveCredential> {
  const salts: Record<string, string> = {};
  const claimCommitments: Record<string, string> = {};

  for (const key of Object.keys(options.claims).sort()) {
    const salt = encodeBase64(nacl.randomBytes(16));
    salts[key] = salt;
    claimCommitments[key] = await computeClaimCommitment(key, options.claims[key], salt);
  }

  const rootVC = issueVerifiableCredential({
    issuer: options.issuer,
    subjectDID: options.subjectDID,
    types: ['SelectiveDisclosureCredential', ...(options.types ?? [])],
    claims: { claimCommitments },
    expiresInMs: options.expiresInMs,
  });

  return { rootVC, claims: { ...options.claims }, salts };
}

/**
 * Holder-side selective derivation revealing only requested claim keys while keeping hidden claims private.
 */
export function deriveDisclosedCredential(
  credential: SelectiveCredential,
  revealKeys: string[]
): DisclosedCredential {
  const disclosedClaims: Record<string, { value: unknown; salt: string }> = {};
  for (const key of revealKeys) {
    if (
      Object.prototype.hasOwnProperty.call(credential.claims, key) &&
      Object.prototype.hasOwnProperty.call(credential.salts, key)
    ) {
      disclosedClaims[key] = {
        value: credential.claims[key],
        salt: credential.salts[key],
      };
    }
  }
  return { rootVC: credential.rootVC, disclosedClaims };
}

/**
 * Verify a selectively disclosed credential's issuer signature, expiry, revocation status, and revealed claim hashes.
 */
export async function verifyDisclosedCredential(
  disclosed: DisclosedCredential,
  nowMs: number = Date.now(),
  revocationRegistry?: RevocationRegistry
): Promise<{ valid: boolean; claims: Record<string, unknown>; reason?: string }> {
  const rootCheck = verifyVerifiableCredential(disclosed.rootVC, nowMs, revocationRegistry);
  if (!rootCheck.valid) {
    return { valid: false, claims: {}, reason: rootCheck.reason };
  }

  const commitments = disclosed.rootVC.credentialSubject?.claimCommitments;
  if (!commitments || typeof commitments !== 'object') {
    return { valid: false, claims: {}, reason: 'Missing claim commitments' };
  }

  const verifiedClaims: Record<string, unknown> = {};
  for (const [key, entry] of Object.entries(disclosed.disclosedClaims)) {
    const expectedCommitment = commitments[key];
    if (!expectedCommitment) {
      return { valid: false, claims: {}, reason: `Unknown disclosed claim: ${key}` };
    }
    const actualCommitment = await computeClaimCommitment(key, entry.value, entry.salt);
    if (actualCommitment !== expectedCommitment) {
      return { valid: false, claims: {}, reason: `Claim commitment mismatch for ${key}` };
    }
    verifiedClaims[key] = entry.value;
  }

  return { valid: true, claims: verifiedClaims };
}

export interface VerifiablePresentation {
  '@context': string[];
  type: string[];
  holder: string;
  challenge: string;
  domain?: string;
  verifiableCredential: Array<VerifiableCredential | DisclosedCredential>;
  createdAt: string;
  signature: string;
}

/**
 * Bundle one or more VCs or selective-disclosure proofs into a challenge-bound Verifiable Presentation
 * signed by the holder DID to prevent cross-verifier replay attacks.
 */
export function createVerifiablePresentation(
  holder: PlayDateIdentity,
  credentials: Array<VerifiableCredential | DisclosedCredential>,
  challenge: string,
  domain?: string
): VerifiablePresentation {
  if (!challenge) {
    throw new Error('Presentation challenge must not be empty');
  }
  const unsigned = {
    '@context': ['https://www.w3.org/2018/credentials/v1'],
    type: ['VerifiablePresentation'],
    holder: holder.did,
    challenge,
    ...(domain !== undefined ? { domain } : {}),
    verifiableCredential: credentials,
    createdAt: new Date().toISOString(),
  };
  return {
    ...unsigned,
    signature: signObject(unsigned, holder.edSecretKey),
  };
}

/**
 * Verify a Verifiable Presentation's holder signature, verifier challenge/domain match,
 * freshness, non-empty credential bundle, and every bundled VC / selective disclosure.
 */
export async function verifyVerifiablePresentation(
  vp: VerifiablePresentation,
  expectedChallenge: string,
  nowMs: number = Date.now(),
  revocationRegistry?: RevocationRegistry,
  expectedDomain?: string,
  maxAgeMs?: number
): Promise<{ valid: boolean; disclosedClaims: Record<string, unknown>[]; reason?: string }> {
  if (!isValidDID(vp.holder)) {
    return { valid: false, disclosedClaims: [], reason: 'Invalid holder DID' };
  }
  if (vp.challenge !== expectedChallenge) {
    return { valid: false, disclosedClaims: [], reason: 'Challenge mismatch' };
  }
  if (expectedDomain !== undefined && vp.domain !== expectedDomain) {
    return { valid: false, disclosedClaims: [], reason: 'Domain mismatch' };
  }
  const createdMs = new Date(vp.createdAt).getTime();
  if (Number.isNaN(createdMs) || createdMs - nowMs > 300_000) {
    return { valid: false, disclosedClaims: [], reason: 'Invalid presentation timestamp' };
  }
  if (maxAgeMs !== undefined && nowMs - createdMs > maxAgeMs) {
    return { valid: false, disclosedClaims: [], reason: 'Presentation expired' };
  }
  if (!Array.isArray(vp.verifiableCredential) || vp.verifiableCredential.length === 0) {
    return { valid: false, disclosedClaims: [], reason: 'Presentation contains no credentials' };
  }

  const { signature, ...unsigned } = vp;
  if (!verifyObjectWithDID(unsigned, signature, vp.holder)) {
    return { valid: false, disclosedClaims: [], reason: 'Invalid holder presentation signature' };
  }

  const disclosedClaims: Record<string, unknown>[] = [];
  for (const item of vp.verifiableCredential) {
    if ('disclosedClaims' in item) {
      if (item.rootVC.credentialSubject?.id !== vp.holder) {
        return { valid: false, disclosedClaims: [], reason: 'Credential subject does not match VP holder' };
      }
      const check = await verifyDisclosedCredential(item, nowMs, revocationRegistry);
      if (!check.valid) {
        return { valid: false, disclosedClaims: [], reason: check.reason };
      }
      disclosedClaims.push(check.claims);
    } else {
      if (item.credentialSubject?.id !== vp.holder) {
        return { valid: false, disclosedClaims: [], reason: 'Credential subject does not match VP holder' };
      }
      const check = verifyVerifiableCredential(item, nowMs, revocationRegistry);
      if (!check.valid) {
        return { valid: false, disclosedClaims: [], reason: check.reason };
      }
      disclosedClaims.push({ ...item.credentialSubject });
    }
  }

  return { valid: true, disclosedClaims };
}

export interface NumericPredicateAttestation {
  attribute: string;
  operator: '>=' | '<=';
  threshold: number;
  satisfied: boolean;
  subjectDID: string;
  issuer: string;
  issuedAt: string;
  signature: string;
}

/**
 * Create an offline signed numeric predicate attestation (proving e.g. score >= 80 without revealing the raw score).
 */
export function issueNumericPredicate(
  issuer: PlayDateIdentity,
  subjectDID: string,
  attribute: string,
  actualValue: number,
  operator: '>=' | '<=',
  threshold: number
): NumericPredicateAttestation {
  if (!isValidDID(subjectDID)) throw new Error(`Invalid subject DID: ${subjectDID}`);
  const satisfied = operator === '>=' ? actualValue >= threshold : actualValue <= threshold;
  const unsigned = {
    attribute,
    operator,
    threshold,
    satisfied,
    subjectDID,
    issuer: issuer.did,
    issuedAt: new Date().toISOString(),
  };
  return {
    ...unsigned,
    signature: signObject(unsigned, issuer.edSecretKey),
  };
}

export interface NumericPredicateExpectation {
  issuer?: string;
  subjectDID?: string;
  attribute?: string;
  operator?: '>=' | '<=';
  threshold?: number;
}

export function verifyNumericPredicate(
  att: NumericPredicateAttestation,
  expected?: NumericPredicateExpectation
): boolean {
  if (!isValidDID(att.issuer) || !isValidDID(att.subjectDID)) return false;
  if (expected) {
    if (expected.issuer !== undefined && att.issuer !== expected.issuer) return false;
    if (expected.subjectDID !== undefined && att.subjectDID !== expected.subjectDID) return false;
    if (expected.attribute !== undefined && att.attribute !== expected.attribute) return false;
    if (expected.operator !== undefined && att.operator !== expected.operator) return false;
    if (expected.threshold !== undefined && att.threshold !== expected.threshold) return false;
  }
  const { signature, ...unsigned } = att;
  return verifyObjectWithDID(unsigned, signature, att.issuer) && att.satisfied;
}
