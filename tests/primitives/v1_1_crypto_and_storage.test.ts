import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, it, expect, afterEach } from 'vitest';
import {
  createIdentity,
  ForwardSecretSession,
  createGroupCharter,
  rotateGroupCharter,
  verifyGroupCharter,
  unwrapGroupKey,
  encryptGroupMessage,
  decryptGroupMessage,
  createRevocationEntry,
  verifyRevocationEntry,
  RevocationRegistry,
  issueVerifiableCredential,
  verifyVerifiableCredential,
  issueSelectiveCredential,
  deriveDisclosedCredential,
  verifyDisclosedCredential,
  EncryptedLocalStorage,
  FileStorageBackend,
  IndexedDBStorageBackend,
  TamperEvidentAuditLog,
  type MinimalIDBFactory,
} from '../../src/index.js';

function createMockIDBFactory(): MinimalIDBFactory {
  const stores = new Map<string, Map<string, unknown>>();
  return {
    open(name: string) {
      const storeMap = stores.get(name) ?? new Map<string, unknown>();
      stores.set(name, storeMap);
      const req: Record<string, unknown> = {
        result: null,
        error: null,
        onupgradeneeded: null,
        onsuccess: null,
        onerror: null,
      };
      const db = {
        objectStoreNames: { contains: () => true },
        createObjectStore: () => ({}),
        transaction: () => ({
          objectStore: () => ({
            get: (k: string) => {
              const r: Record<string, unknown> = { result: storeMap.get(k), onsuccess: null, onerror: null };
              queueMicrotask(() => (r.onsuccess as (() => void) | null)?.());
              return r;
            },
            put: (v: unknown, k: string) => {
              storeMap.set(k, v);
              const r: Record<string, unknown> = { onsuccess: null, onerror: null };
              queueMicrotask(() => (r.onsuccess as (() => void) | null)?.());
              return r;
            },
            delete: (k: string) => {
              storeMap.delete(k);
              const r: Record<string, unknown> = { onsuccess: null, onerror: null };
              queueMicrotask(() => (r.onsuccess as (() => void) | null)?.());
              return r;
            },
            getAllKeys: () => {
              const r: Record<string, unknown> = { result: Array.from(storeMap.keys()), onsuccess: null, onerror: null };
              queueMicrotask(() => (r.onsuccess as (() => void) | null)?.());
              return r;
            },
          }),
        }),
      };
      req.result = db;
      queueMicrotask(() => {
        (req.onupgradeneeded as (() => void) | null)?.();
        (req.onsuccess as (() => void) | null)?.();
      });
      return req as unknown as IDBOpenDBRequest;
    },
  };
}

describe('PlayDateTech v1.1.0 Primitives — Ratchet, Groups, Revocation, Selective VC & Storage Backends', () => {
  const tempDirs: string[] = [];

  afterEach(async () => {
    for (const dir of tempDirs.splice(0)) {
      await rm(dir, { recursive: true, force: true });
    }
  });

  it('ForwardSecretSession: bidirectional encryption, out-of-order skipped keys, replay rejection & state restore', async () => {
    const alice = createIdentity();
    const bob = createIdentity();
    const mallory = createIdentity();

    const sAlice = await ForwardSecretSession.create(alice, bob.did, { maxSkip: 3 });
    const sBob = await ForwardSecretSession.create(bob, alice.did, { maxSkip: 3 });

    const p0 = await sAlice.encrypt(new TextEncoder().encode('msg-0'));
    const p1 = await sAlice.encrypt(new TextEncoder().encode('msg-1'));
    const p2 = await sAlice.encrypt(new TextEncoder().encode('msg-2'));

    // Out-of-order: Bob receives p2 first, caching keys for step 0 & 1
    expect(new TextDecoder().decode((await sBob.decrypt(p2))!)).toBe('msg-2');
    expect(new TextDecoder().decode((await sBob.decrypt(p0))!)).toBe('msg-0');

    // Export/import mid-session preserves skipped key 1
    const restoredBob = ForwardSecretSession.importState(sBob.exportState(), 3);
    expect(new TextDecoder().decode((await restoredBob.decrypt(p1))!)).toBe('msg-1');

    // Replay of already-consumed step 0 & 2 is rejected
    expect(await restoredBob.decrypt(p0)).toBeNull();
    expect(await restoredBob.decrypt(p2)).toBeNull();

    // Reverse direction Bob -> Alice
    const reply = await restoredBob.encrypt(new TextEncoder().encode('ack-from-bob'));
    expect(new TextDecoder().decode((await sAlice.decrypt(reply))!)).toBe('ack-from-bob');

    // Wrong DID or maxSkip exceeded rejected
    const sMallory = await ForwardSecretSession.create(mallory, alice.did);
    expect(await sMallory.decrypt(p0)).toBeNull();
    const farFuture = { ...p0, step: 99 };
    expect(await restoredBob.decrypt(farFuture)).toBeNull();

    // Corrupted ciphertext rejected without mutating receiving state
    const corrupted = { ...reply, ciphertext: 'AAAA' };
    expect(await sAlice.decrypt(corrupted)).toBeNull();
  });

  it('ForwardSecretSession: Signal Double Ratchet post-compromise recovery (PCS), periodic X25519 rotation & atomic epoch guards', async () => {
    const alice = createIdentity();
    const bob = createIdentity();

    const sAlice = await ForwardSecretSession.create(alice, bob.did, { maxSkip: 5, dhRatchetInterval: 2 });
    const sBob = await ForwardSecretSession.create(bob, alice.did, { maxSkip: 5, dhRatchetInterval: 2 });

    // Epoch 0 initial delivery so Bob observes Alice's initial ephemeral X25519 key
    const pInit = await sAlice.encrypt(new TextEncoder().encode('hello-bob'));
    expect(new TextDecoder().decode((await sBob.decrypt(pInit))!)).toBe('hello-bob');

    // Attacker compromises COMPLETE session state of BOTH Alice and Bob
    const attackerAlice = ForwardSecretSession.importState(sAlice.exportState(), 5);
    const attackerBob = ForwardSecretSession.importState(sBob.exportState(), 5);

    // One ephemeral X25519 ping-pong turn heals both directions (Post-Compromise Security)
    const healBtoA = await sBob.encrypt(new TextEncoder().encode('bob-rotates-dh'));
    expect(healBtoA.dhEpoch).toBe(1);
    expect(new TextDecoder().decode((await sAlice.decrypt(healBtoA))!)).toBe('bob-rotates-dh');

    const sealedAtoB = await sAlice.encrypt(new TextEncoder().encode('post-compromise-secret-ab'));
    expect(sealedAtoB.dhEpoch).toBe(1);
    expect(new TextDecoder().decode((await sBob.decrypt(sealedAtoB))!)).toBe('post-compromise-secret-ab');

    // Compromised Bob snapshot lacks Bob's freshly generated ephemeral X25519 secret -> CANNOT decrypt A->B
    expect(await attackerBob.decrypt(sealedAtoB)).toBeNull();

    const sealedBtoA = await sBob.encrypt(new TextEncoder().encode('post-compromise-secret-ba'));
    expect(sealedBtoA.dhEpoch).toBe(2);
    expect(new TextDecoder().decode((await sAlice.decrypt(sealedBtoA))!)).toBe('post-compromise-secret-ba');

    // Compromised Alice snapshot lacks Alice's fresh ephemeral X25519 secret -> CANNOT decrypt B->A
    await attackerAlice.decrypt(healBtoA);
    expect(await attackerAlice.decrypt(sealedBtoA)).toBeNull();

    // Periodic ephemeral X25519 rotation (dhRatchetInterval = 2) with out-of-order delivery across epochs
    const b1 = await sAlice.encrypt(new TextEncoder().encode('burst-e2-0'));
    const b2 = await sAlice.encrypt(new TextEncoder().encode('burst-e2-1'));
    const b3 = await sAlice.encrypt(new TextEncoder().encode('burst-e3-0-rotated'));
    expect(b1.dhEpoch).toBe(2);
    expect(b2.dhEpoch).toBe(2);
    expect(b3.dhEpoch).toBe(3);
    expect(b3.prevChainLen).toBe(2);

    // Bob receives epoch 3 BEFORE epoch 2's trailing packet b2 -> still decrypts both cleanly
    expect(new TextDecoder().decode((await sBob.decrypt(b1))!)).toBe('burst-e2-0');
    expect(new TextDecoder().decode((await sBob.decrypt(b3))!)).toBe('burst-e3-0-rotated');
    expect(new TextDecoder().decode((await sBob.decrypt(b2))!)).toBe('burst-e2-1');
    expect(sBob.getDhRatchetStats().recvDhEpoch).toBe(3);

    // Tampered next-epoch packet must NOT mutate Bob's epoch or chain state
    const forgedEpoch4 = await sAlice.encrypt(new TextEncoder().encode('legit-next'));
    const b4Next = await sAlice.encrypt(new TextEncoder().encode('e3-step1'));
    const b5Periodic = await sAlice.encrypt(new TextEncoder().encode('e4-periodic'));
    expect(b5Periodic.dhEpoch).toBe(4);
    expect(await sBob.decrypt({ ...b5Periodic, ciphertext: 'forged==' })).toBeNull();
    expect(sBob.getDhRatchetStats().recvDhEpoch).toBe(3);

    // Valid packets still decrypt after rejected tamper attempt
    expect(new TextDecoder().decode((await sBob.decrypt(forgedEpoch4))!)).toBe('legit-next');
    expect(new TextDecoder().decode((await sBob.decrypt(b4Next))!)).toBe('e3-step1');
    expect(new TextDecoder().decode((await sBob.decrypt(b5Periodic))!)).toBe('e4-periodic');

    // Single-step next-epoch guards (before fB enters epoch 1!) + skipping step 0 inside new epoch
    const fA = await ForwardSecretSession.create(alice, bob.did, { maxSkip: 5 });
    const fB = await ForwardSecretSession.create(bob, alice.did, { maxSkip: 5 });
    await fB.decrypt(await fA.encrypt(new TextEncoder().encode('m0')));
    await fA.decrypt(await fB.encrypt(new TextEncoder().encode('r0')));
    const sk0 = await fA.encrypt(new TextEncoder().encode('e1-0'));
    const sk1 = await fA.encrypt(new TextEncoder().encode('e1-1'));
    expect(await fB.decrypt({ ...sk0, dhAcked: 'unknown-pub' })).toBeNull();
    expect(await fB.decrypt({ ...sk0, dhPublicKey: 'AAAA' })).toBeNull();
    expect(await fB.decrypt({ ...sk0, dhPublicKey: 123 as unknown as string })).toBeNull();
    expect(await fB.decrypt({ ...sk0, step: 99 })).toBeNull();
    expect(await fB.decrypt({ ...sk0, dhEpoch: 99 })).toBeNull();
    expect(await fB.decrypt({ ...sk0, prevChainLen: 999 })).toBeNull();
    expect(new TextDecoder().decode((await fB.decrypt(sk1))!)).toBe('e1-1');
    expect(new TextDecoder().decode((await fB.decrypt(sk0))!)).toBe('e1-0');

    // Explicit ratchetDH() cap (<= 4 retained local DH keys) & epoch/step guards
    const freshA = await ForwardSecretSession.create(alice, bob.did);
    expect(await freshA.ratchetDH()).toBe(false);
    expect(await freshA.decrypt({ ...forgedEpoch4, step: -1 })).toBeNull();
    expect(await freshA.decrypt({ ...forgedEpoch4, dhEpoch: -1 })).toBeNull();
    expect(await sBob.decrypt(pInit)).toBeNull(); // old epoch < recvDhEpoch
    expect(await sAlice.ratchetDH()).toBe(true);
    expect(await sAlice.ratchetDH()).toBe(true);
    expect(await sAlice.ratchetDH()).toBe(true);
    expect(sAlice.getDhRatchetStats().localDhKeyCount).toBeLessThanOrEqual(4);

    // Legacy v1 state snapshot compatibility
    const legacyRestored = ForwardSecretSession.importState({
      localDID: alice.did,
      remoteDID: bob.did,
      sendChainKey: sAlice.exportState().sendChainKey,
      recvChainKey: sAlice.exportState().recvChainKey,
      sendStep: 0,
      recvStep: 0,
      skippedKeys: [[0, 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=']],
    });
    expect(legacyRestored.getDhRatchetStats().sendDhEpoch).toBe(0);
  });

  it('GroupEncryption: charter creation, unwrap, encrypt/decrypt & epoch key rotation excluding evicted members', () => {
    const admin = createIdentity();
    const bob = createIdentity();
    const carol = createIdentity();
    const outsider = createIdentity();

    expect(() => createGroupCharter(admin, 'g1', ['invalid-did'])).toThrow(/Invalid group member DID/);

    const { charter, groupKey } = createGroupCharter(admin, 'family-group', [bob.did, carol.did]);
    expect(verifyGroupCharter(charter)).toBe(true);
    expect(unwrapGroupKey(charter, bob)).toEqual(groupKey);
    expect(unwrapGroupKey(charter, outsider)).toBeNull();

    const tamperedCharter = { ...charter, epoch: 99 };
    expect(verifyGroupCharter(tamperedCharter)).toBe(false);
    expect(unwrapGroupKey(tamperedCharter, bob)).toBeNull();

    const msg = encryptGroupMessage(charter, groupKey, bob, new TextEncoder().encode('Park at 3pm'));
    expect(new TextDecoder().decode(decryptGroupMessage(msg, groupKey, charter)!)).toBe('Park at 3pm');
    expect(decryptGroupMessage({ ...msg, epoch: 99 }, groupKey, charter)).toBeNull();
    expect(decryptGroupMessage({ ...msg, signature: 'bad' }, groupKey, charter)).toBeNull();
    expect(decryptGroupMessage({ ...msg, ciphertext: 'bad' }, groupKey)).toBeNull();

    // Non-admin cannot rotate charter
    expect(() => rotateGroupCharter(charter, bob, [bob.did])).toThrow(/group admin/);

    // Evict Carol on epoch 2
    const rotated = rotateGroupCharter(charter, admin, [bob.did]);
    expect(rotated.charter.epoch).toBe(2);
    expect(unwrapGroupKey(rotated.charter, bob)).toEqual(rotated.groupKey);
    expect(unwrapGroupKey(rotated.charter, carol)).toBeNull();

    const secretEpoch2 = encryptGroupMessage(rotated.charter, rotated.groupKey, admin, new TextEncoder().encode('Epoch 2'));
    expect(decryptGroupMessage(secretEpoch2, groupKey)).toBeNull(); // Old epoch 1 key cannot decrypt epoch 2
    expect(new TextDecoder().decode(decryptGroupMessage(secretEpoch2, rotated.groupKey, rotated.charter)!)).toBe('Epoch 2');
  });

  it('Credentials v1.1: offline RevocationRegistry + salted selective claim disclosure', async () => {
    const issuer = createIdentity();
    const holder = createIdentity();
    const rogue = createIdentity();

    const vc = issueVerifiableCredential({
      issuer,
      subjectDID: holder.did,
      claims: { role: 'doctor', licenseId: 'MD-8841' },
    });

    const registry = new RevocationRegistry();
    expect(verifyVerifiableCredential(vc, Date.now(), registry).valid).toBe(true);

    const badRevoke = createRevocationEntry(rogue, vc.id, 'spoof');
    expect(verifyRevocationEntry(badRevoke)).toBe(true);
    expect(registry.revoke(badRevoke, issuer.did)).toBe(false);
    expect(registry.revoke({ ...badRevoke, signature: 'bad' })).toBe(false);

    const revEntry = createRevocationEntry(issuer, vc.id, 'key lost');
    expect(registry.revoke(revEntry, issuer.did)).toBe(true);
    expect(registry.getEntry(vc.id)?.reason).toBe('key lost');
    expect(verifyVerifiableCredential(vc, Date.now(), registry)).toEqual({
      valid: false,
      reason: 'Credential revoked',
    });

    const importedReg = new RevocationRegistry();
    expect(importedReg.importEntries(registry.exportEntries())).toBe(1);
    expect(importedReg.isRevoked(vc.id, issuer.did)).toBe(true);

    // Salted Selective Disclosure VC
    const sdvc = await issueSelectiveCredential({
      issuer,
      subjectDID: holder.did,
      types: ['CitizenID'],
      claims: { ageOver18: true, fullName: 'Alice Citizen', nationalId: '998877' },
    });

    const partial = deriveDisclosedCredential(sdvc, ['ageOver18']);
    expect(Object.keys(partial.disclosedClaims)).toEqual(['ageOver18']);

    const check = await verifyDisclosedCredential(partial);
    expect(check.valid).toBe(true);
    expect(check.claims).toEqual({ ageOver18: true });

    // Tampered disclosed value & unknown claim fail
    const forgedValue = {
      ...partial,
      disclosedClaims: { ageOver18: { value: false, salt: partial.disclosedClaims.ageOver18.salt } },
    };
    expect((await verifyDisclosedCredential(forgedValue)).valid).toBe(false);

    const unknownClaim = {
      ...partial,
      disclosedClaims: { admin: { value: true, salt: 'abc' } },
    };
    expect((await verifyDisclosedCredential(unknownClaim)).valid).toBe(false);

    // Revoking selective rootVC rejects derived disclosure too
    registry.revoke(createRevocationEntry(issuer, sdvc.rootVC.id, 'revoked'));
    expect((await verifyDisclosedCredential(partial, Date.now(), registry)).reason).toBe('Credential revoked');
  });

  it('Durable StorageBackends (FileStorageBackend, IndexedDBStorageBackend) & TamperEvidentAuditLog snapshot', async () => {
    const dir = await mkdtemp(join(tmpdir(), 'pdt-storage-'));
    tempDirs.push(dir);
    const vaultPath = join(dir, 'nested', 'vault.json');

    const id = createIdentity();
    const backend1 = new FileStorageBackend(vaultPath);
    const storage1 = new EncryptedLocalStorage(backend1, 2_000);
    await storage1.unlock(id.edSecretKey);
    await storage1.set('secret:note', { msg: 'persisted-on-disk' });
    await storage1.set('secret:temp', 'remove-me');
    await backend1.removeItem('secret:temp');
    expect((await backend1.keys()).length).toBeGreaterThanOrEqual(2);

    // Re-open fresh instance pointing to the same file
    const storage2 = new EncryptedLocalStorage(new FileStorageBackend(vaultPath), 2_000);
    await storage2.unlock(id.edSecretKey);
    expect(await storage2.get('secret:note')).toEqual({ msg: 'persisted-on-disk' });

    // IndexedDB backend (mock IDB factory + missing global error)
    const missingIdb = new IndexedDBStorageBackend('db', 'kv', undefined);
    await expect(missingIdb.getItem('x')).rejects.toThrow(/not available/);

    const idbBackend = new IndexedDBStorageBackend('pdt-test', 'kv', createMockIDBFactory());
    await idbBackend.setItem('k1', 'v1');
    expect(await idbBackend.getItem('k1')).toBe('v1');
    expect(await idbBackend.keys()).toEqual(['k1']);
    await idbBackend.removeItem('k1');
    expect(await idbBackend.getItem('k1')).toBeNull();

    // TamperEvidentAuditLog export/import
    const log = new TamperEvidentAuditLog();
    await log.append(id, 'E1', { a: 1 });
    await log.append(id, 'E2', { b: 2 });
    const exported = log.exportEntries();

    const restoredLog = new TamperEvidentAuditLog();
    expect((await restoredLog.importEntries(exported)).valid).toBe(true);
    expect(restoredLog.getEntries()).toHaveLength(2);

    const corruptedExport = [{ ...exported[0], eventType: 'TAMPERED' }, exported[1]];
    expect((await restoredLog.importEntries(corruptedExport)).valid).toBe(false);
  });
});
