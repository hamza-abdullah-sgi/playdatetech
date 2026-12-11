import { describe, it, expect } from 'vitest';
import {
  createIdentity,
  splitSecretShamir,
  combineSharesShamir,
  createSocialRecoveryBundle,
  verifySocialRecoveryBundle,
  unwrapGuardianShare,
  recoverIdentityFromShares,
  CRDTSyncDoc,
  CRDTSet,
  CRDTCounter,
  CRDTList,
  issueVerifiableCredential,
  issueSelectiveCredential,
  deriveDisclosedCredential,
  createVerifiablePresentation,
  verifyVerifiablePresentation,
  issueNumericPredicate,
  verifyNumericPredicate,
  RevocationRegistry,
  createRevocationEntry,
} from '../../src/index.js';

describe('PlayDateTech v1.2.0 Primitives — Social Recovery, CRDT Extensions, Delta Sync, VPs & Predicates', () => {
  it('Shamir & SocialRecovery: 3-of-5 recovery restores exact identity while <3 or tampered shares fail', () => {
    const secret = new TextEncoder().encode('super-secret-32-byte-root-seed!!');
    expect(() => splitSecretShamir(new Uint8Array(), 3, 2)).toThrow(/empty/);
    expect(() => splitSecretShamir(secret, 2, 3)).toThrow(/2 <= threshold/);
    expect(() => combineSharesShamir([{ index: 1, dataBase64: 'AAAA' }])).toThrow(/At least 2/);

    const rawShares = splitSecretShamir(secret, 5, 3);
    expect(rawShares).toHaveLength(5);
    expect(combineSharesShamir([rawShares[0], rawShares[2], rawShares[4]])).toEqual(secret);
    expect(combineSharesShamir([rawShares[1], rawShares[3], rawShares[0]])).toEqual(secret);
    expect(() => combineSharesShamir([rawShares[0], rawShares[0]])).toThrow(/duplicate/);
    expect(() => combineSharesShamir([rawShares[0], { index: 2, dataBase64: 'AA==' }])).toThrow(/Mismatched/);

    // Full guardian bundle workflow
    const owner = createIdentity();
    const guardians = Array.from({ length: 4 }, () => createIdentity());
    const outsider = createIdentity();

    expect(() => createSocialRecoveryBundle(owner, ['bad-did'], 2)).toThrow(/Invalid guardian/);
    const bundle = createSocialRecoveryBundle(
      owner,
      guardians.map((g) => g.did),
      2
    );
    expect(verifySocialRecoveryBundle(bundle)).toBe(true);
    expect(unwrapGuardianShare(bundle, outsider)).toBeNull();

    const g1Share = unwrapGuardianShare(bundle, guardians[0])!;
    const g3Share = unwrapGuardianShare(bundle, guardians[2])!;
    expect(g1Share).not.toBeNull();

    expect(() => recoverIdentityFromShares(bundle, [g1Share])).toThrow(/Need at least 2/);
    const recovered = recoverIdentityFromShares(bundle, [g1Share, g3Share]);
    expect(recovered.did).toBe(owner.did);
    expect(recovered.edPublicKey).toEqual(owner.edPublicKey);

    const badBundle = { ...bundle, threshold: 99 };
    expect(verifySocialRecoveryBundle(badBundle)).toBe(false);
    expect(() => recoverIdentityFromShares(badBundle, [g1Share, g3Share])).toThrow(/Invalid recovery/);
  });

  it('CRDT delta sync + CRDTSet + CRDTCounter + CRDTList converge across offline replicas', () => {
    // CRDTSyncDoc delta sync
    const d1 = new CRDTSyncDoc('did:key:a');
    d1.set('k1', 'v1');
    const c1 = d1.getClock();
    d1.set('k2', 'v2');
    const delta = d1.diffSince(c1);
    expect(Object.keys(delta.entries)).toEqual(['k2']);

    const d2 = new CRDTSyncDoc('did:key:b');
    d2.merge(delta);
    expect(d2.get('k2')).toBe('v2');
    expect(d2.get('k1')).toBeUndefined();

    // CRDTSet (OR-Set)
    const sA = new CRDTSet<string>('did:key:a');
    const sB = new CRDTSet<string>('did:key:b');
    sA.add('apples');
    sA.add('bananas');
    sB.add('cherries');
    sB.loadAndMerge(sA.save());
    sB.remove('bananas');
    sA.loadAndMerge(sB.save());
    expect(sA.has('bananas')).toBe(false);
    expect(new Set(sA.values())).toEqual(new Set(['apples', 'cherries']));

    // CRDTCounter (PN-Counter)
    const pA = new CRDTCounter('did:key:a');
    const pB = new CRDTCounter('did:key:b');
    expect(() => pA.increment(-1)).toThrow();
    expect(() => pA.decrement(-1)).toThrow();
    pA.increment(5);
    pA.decrement(1);
    pB.increment(3);
    pA.merge(pB.getSnapshot());
    pB.merge(pA.getSnapshot());
    expect(pA.value()).toBe(7);
    expect(pB.value()).toBe(7);

    // CRDTList
    const lA = new CRDTList<string>('did:key:a');
    const lB = new CRDTList<string>('did:key:b');
    const first = lA.append('first');
    lA.append('second');
    lB.append('from-b');
    lA.merge(lB.getSnapshot());
    lA.deleteById(first.id);
    lB.merge(lA.getSnapshot());
    expect(lA.toArray()).toEqual(lB.toArray());
    expect(lB.toArray()).not.toContain('first');
    expect(lA.deleteById('missing')).toBe(false);
  });

  it('Verifiable Presentations (challenge replay protection) & Numeric Predicates', async () => {
    const issuer = createIdentity();
    const holder = createIdentity();
    const wrongHolder = createIdentity();

    const stdVC = issueVerifiableCredential({ issuer, subjectDID: holder.did, claims: { role: 'nurse' } });
    const sdVC = await issueSelectiveCredential({
      issuer,
      subjectDID: holder.did,
      claims: { clearance: 'level-2', homeAddress: 'Secret St' },
    });
    const disclosed = deriveDisclosedCredential(sdVC, ['clearance']);

    const vp = createVerifiablePresentation(holder, [stdVC, disclosed], 'nonce-2026-xyz', 'hospital.local');
    expect(() => createVerifiablePresentation(holder, [stdVC], '')).toThrow(/challenge/);

    const revRegistry = new RevocationRegistry();
    const ok = await verifyVerifiablePresentation(vp, 'nonce-2026-xyz', Date.now(), revRegistry);
    expect(ok.valid).toBe(true);
    expect(ok.disclosedClaims[1]).toEqual({ clearance: 'level-2' });

    // Challenge replay rejection & wrong signer rejection
    expect((await verifyVerifiablePresentation(vp, 'wrong-nonce')).reason).toBe('Challenge mismatch');
    expect((await verifyVerifiablePresentation({ ...vp, holder: 'bad' }, 'nonce-2026-xyz')).reason).toBe('Invalid holder DID');
    expect((await verifyVerifiablePresentation({ ...vp, signature: 'bad' }, 'nonce-2026-xyz')).reason).toBe('Invalid holder presentation signature');

    const foreignVC = issueVerifiableCredential({ issuer, subjectDID: wrongHolder.did, claims: { role: 'other' } });
    const badSubVP = createVerifiablePresentation(holder, [foreignVC], 'c1');
    expect((await verifyVerifiablePresentation(badSubVP, 'c1')).reason).toMatch(/does not match VP holder/);

    // Revoking bundled VC rejects entire VP
    revRegistry.revoke(createRevocationEntry(issuer, stdVC.id, 'revoked'));
    expect((await verifyVerifiablePresentation(vp, 'nonce-2026-xyz', Date.now(), revRegistry)).reason).toBe('Credential revoked');

    // Numeric Predicate proofs
    const passPred = issueNumericPredicate(issuer, holder.did, 'trustScore', 92, '>=', 80);
    const failPred = issueNumericPredicate(issuer, holder.did, 'age', 16, '>=', 18);
    expect(verifyNumericPredicate(passPred)).toBe(true);
    expect(verifyNumericPredicate(failPred)).toBe(false);
    expect(verifyNumericPredicate({ ...passPred, threshold: 10 })).toBe(false);
  });
});
