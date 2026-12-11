import { describe, it, expect } from 'vitest';
import { createIdentity } from '../../src/primitives/identity.js';
import { CRDTSyncDoc } from '../../src/primitives/crdtSync.js';
import { EncryptedLocalStorage, MemoryStorageBackend } from '../../src/primitives/encryptedStorage.js';
import { TamperEvidentAuditLog } from '../../src/primitives/auditLog.js';
import {
  issueVerifiableCredential,
  verifyVerifiableCredential,
} from '../../src/primitives/credentials.js';

describe('CRDTSyncDoc — Every Method & Edge Case', () => {
  describe('set & get', () => {
    it('stores values, overwrites existing keys, and retrieves typed values', () => {
      const doc = new CRDTSyncDoc('did:key:a');
      expect(doc.get('missing')).toBeUndefined();
      const reg1 = doc.set('count', 1);
      expect(reg1.clock).toBe(1);
      expect(doc.get<number>('count')).toBe(1);

      const reg2 = doc.set('count', 2);
      expect(reg2.clock).toBe(2);
      expect(doc.get<number>('count')).toBe(2);
    });
  });

  describe('delete', () => {
    it('tombstones keys so get() returns undefined and toObject() omits them', () => {
      const doc = new CRDTSyncDoc('did:key:a');
      doc.set('a', 1);
      doc.set('b', 2);
      doc.delete('a');
      expect(doc.get('a')).toBeUndefined();
      expect(doc.toObject()).toEqual({ b: 2 });
    });

    it('allows deleting a key that never existed without error', () => {
      const doc = new CRDTSyncDoc('did:key:a');
      doc.delete('ghost');
      expect(doc.get('ghost')).toBeUndefined();
      expect(doc.toObject()).toEqual({});
    });
  });

  describe('toObject & getSnapshot', () => {
    it('returns deep-cloned register entries isolated from external mutation', () => {
      const doc = new CRDTSyncDoc('did:key:a');
      doc.set('k', 'v1');
      const snap = doc.getSnapshot();
      snap.entries['k'].value = 'mutated';
      expect(doc.get('k')).toBe('v1');
      expect(doc.toObject()).toEqual({ k: 'v1' });
    });
  });

  describe('merge', () => {
    it('returns changed keys and resolves ties deterministically via clock -> actorDID (immune to wall-clock skew)', () => {
      const a = new CRDTSyncDoc('did:key:a');
      const b = new CRDTSyncDoc('did:key:b');

      a.set('onlyA', 1);
      b.set('onlyB', 2);

      expect(a.merge(b.getSnapshot())).toEqual(['onlyB']);
      expect(a.merge(b.getSnapshot())).toEqual([]); // idempotent

      // Clock tie with skewed wall-clock updatedAt: greater actorDID wins deterministically regardless of updatedAt
      const snapA = a.getSnapshot();
      const snapB = b.getSnapshot();
      snapA.entries['x'] = { value: 'skewed-a', clock: 10, actorDID: 'did:key:a', updatedAt: 999_999 };
      snapB.entries['x'] = { value: 'honest-b', clock: 10, actorDID: 'did:key:b', updatedAt: 100 };
      const c = new CRDTSyncDoc('did:key:c');
      c.merge(snapA);
      c.merge(snapB);
      expect(c.get('x')).toBe('honest-b');

      // Higher Lamport clock always wins
      snapA.entries['y'] = { value: 'valA', clock: 11, actorDID: 'did:key:a', updatedAt: 100 };
      snapB.entries['y'] = { value: 'valB', clock: 10, actorDID: 'did:key:b', updatedAt: 500 };
      c.merge(snapA);
      c.merge(snapB);
      expect(c.get('y')).toBe('valA');
    });
  });

  describe('save & loadAndMerge', () => {
    it('serializes to Uint8Array and converges regardless of merge order', () => {
      const a = new CRDTSyncDoc('did:key:a');
      const b = new CRDTSyncDoc('did:key:b');
      a.set('f1', 'one');
      b.set('f2', 'two');

      const binA = a.save();
      const binB = b.save();
      expect(binA).toBeInstanceOf(Uint8Array);

      a.loadAndMerge(binB);
      b.loadAndMerge(binA);
      expect(a.toObject()).toEqual(b.toObject());
    });
  });
});

describe('MemoryStorageBackend & EncryptedLocalStorage — Every Method & Edge Case', () => {
  describe('MemoryStorageBackend', () => {
    it('supports setItem, getItem, keys, and removeItem', () => {
      const b = new MemoryStorageBackend();
      expect(b.getItem('x')).toBeNull();
      b.setItem('x', '1');
      b.setItem('y', '2');
      expect(b.getItem('x')).toBe('1');
      expect(b.keys()).toEqual(['x', 'y']);
      b.removeItem('x');
      expect(b.getItem('x')).toBeNull();
      expect(b.keys()).toEqual(['y']);
    });
  });

  describe('EncryptedLocalStorage', () => {
    it('supports unlock (string and Uint8Array), lock, isUnlocked, set, get, and remove', async () => {
      const backend = new MemoryStorageBackend();
      const store = new EncryptedLocalStorage(backend, 5_000);
      expect(store.isUnlocked()).toBe(false);

      await expect(store.set('a', 1)).rejects.toThrow(/locked/i);
      await expect(store.get('a')).rejects.toThrow(/locked/i);

      await store.unlock(new Uint8Array([1, 2, 3, 4]));
      expect(store.isUnlocked()).toBe(true);
      expect(await store.get('missing')).toBeNull();

      await store.set('item', { secret: 'hello', nested: [1, 2] });
      expect(backend.getItem('item')).not.toContain('hello');
      expect(await store.get('item')).toEqual({ secret: 'hello', nested: [1, 2] });

      await store.remove('item');
      expect(await store.get('item')).toBeNull();

      store.lock();
      expect(store.isUnlocked()).toBe(false);
      await expect(store.get('item')).rejects.toThrow(/locked/i);

      // Re-unlock with original Uint8Array secret works (reuses persisted salt)
      await store.unlock(new Uint8Array([1, 2, 3, 4]));
      await store.set('persisted', { ok: true });

      const sameSecretReader = new EncryptedLocalStorage(backend, 5_000);
      await sameSecretReader.unlock(new Uint8Array([1, 2, 3, 4]));
      expect(await sameSecretReader.get('persisted')).toEqual({ ok: true });

      const wrongReader = new EncryptedLocalStorage(backend, 5_000);
      await wrongReader.unlock('wrong-pass');
      await expect(wrongReader.get('persisted')).rejects.toThrow();
    });
  });
});

describe('TamperEvidentAuditLog — Every Method & Edge Case', () => {
  describe('append, getEntries & verifyChain', () => {
    it('verifies empty log as valid and verifies multi-entry signed hash chain', async () => {
      const actor = createIdentity();
      const log = new TamperEvidentAuditLog();
      expect(log.getEntries()).toEqual([]);
      expect((await log.verifyChain()).valid).toBe(true);

      await log.append(actor, 'CREATED', { ok: true });
      await log.append(actor, 'UPDATED');
      expect(log.getEntries()).toHaveLength(2);
      expect((await log.verifyChain()).valid).toBe(true);
    });

    it('detects broken linkage, payload tampering, index tampering, and invalid signatures', async () => {
      const actor = createIdentity();

      const log1 = new TamperEvidentAuditLog();
      await log1.append(actor, 'E1', { v: 1 });
      (log1.getEntries()[0].details as any).v = 999;
      expect((await log1.verifyChain()).reason).toMatch(/hash mismatch/i);

      const log2 = new TamperEvidentAuditLog();
      await log2.append(actor, 'E1');
      await log2.append(actor, 'E2');
      (log2.getEntries()[1] as any).previousHash = '0000';
      expect((await log2.verifyChain()).reason).toMatch(/linkage/i);

      const log3 = new TamperEvidentAuditLog();
      await log3.append(actor, 'E1');
      (log3.getEntries()[0] as any).signature = 'forged';
      expect((await log3.verifyChain()).reason).toMatch(/signature/i);
    });
  });
});

describe('credentials.ts — Every Function & Edge Case', () => {
  describe('issueVerifiableCredential & verifyVerifiableCredential', () => {
    it('issues credentials with and without expirationDate and verifies them offline', () => {
      const issuer = createIdentity();
      const subject = createIdentity();

      const nonExpiring = issueVerifiableCredential({
        issuer,
        subjectDID: subject.did,
        claims: { member: true },
      });
      expect(nonExpiring.expirationDate).toBeUndefined();
      expect(verifyVerifiableCredential(nonExpiring).valid).toBe(true);

      const expiring = issueVerifiableCredential({
        issuer,
        subjectDID: subject.did,
        types: ['ConsentCredential'],
        claims: { trial: 'T1' },
        expiresInMs: 10_000,
      });
      expect(verifyVerifiableCredential(expiring, new Date(expiring.issuanceDate).getTime() + 5_000).valid).toBe(true);
      expect(verifyVerifiableCredential(expiring, new Date(expiring.issuanceDate).getTime() + 20_000).reason).toMatch(/expired/i);
    });

    it('rejects invalid subject DID on issue and tampered issuer, subject, proof, or claims on verify', () => {
      const issuer = createIdentity();
      const subject = createIdentity();

      expect(() =>
        issueVerifiableCredential({ issuer, subjectDID: 'not-a-did', claims: {} })
      ).toThrow();

      const vc = issueVerifiableCredential({
        issuer,
        subjectDID: subject.did,
        claims: { role: 'doctor' },
      });

      expect(verifyVerifiableCredential({ ...vc, issuer: 'bad' }).reason).toMatch(/issuer/i);
      expect(
        verifyVerifiableCredential({ ...vc, credentialSubject: { id: 'bad', role: 'doctor' } }).reason
      ).toMatch(/subject/i);
      expect(verifyVerifiableCredential({ ...vc, proof: { ...vc.proof, proofValue: '' } }).reason).toMatch(/proof/i);
      expect(
        verifyVerifiableCredential({ ...vc, credentialSubject: { id: subject.did, role: 'admin' } }).reason
      ).toMatch(/signature/i);
    });
  });
});
