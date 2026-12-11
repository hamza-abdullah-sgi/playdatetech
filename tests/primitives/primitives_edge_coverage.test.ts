import * as fs from 'node:fs/promises';
import * as os from 'node:os';
import * as path from 'node:path';
import { describe, expect, it } from 'vitest';
import {
  CRDTCounter,
  CRDTList,
  CRDTSet,
} from '../../src/primitives/crdtExtensions.js';
import {
  createRevocationEntry,
  createVerifiablePresentation,
  deriveDisclosedCredential,
  issueSelectiveCredential,
  issueVerifiableCredential,
  RevocationRegistry,
  verifyVerifiablePresentation,
} from '../../src/primitives/credentials.js';
import {
  EncryptedLocalStorage,
  MemoryStorageBackend,
} from '../../src/primitives/encryptedStorage.js';
import {
  createGroupCharter,
  decryptGroupMessage,
  encryptGroupMessage,
} from '../../src/primitives/groupEncryption.js';
import { createIdentity } from '../../src/primitives/identity.js';
import { ForwardSecretSession } from '../../src/primitives/ratchet.js';
import {
  combineSharesShamir,
  createSocialRecoveryBundle,
  recoverIdentityFromShares,
  splitSecretShamir,
  unwrapGuardianShare,
  verifySocialRecoveryBundle,
} from '../../src/primitives/socialRecovery.js';
import {
  FileStorageBackend,
  IndexedDBStorageBackend,
  type MinimalIDBFactory,
} from '../../src/primitives/storageBackends.js';

describe('PlayDateTech Primitives — Complete Method & Branch Verification', () => {
  it('CRDTSet, CRDTCounter & CRDTList handle guards, tie-breakers, and remote tombstones', () => {
    const a = createIdentity();
    const b = createIdentity();
    const [lowDID, highDID] = [a.did, b.did].sort();

    const set = new CRDTSet<{ id: string }>(a.did);
    set.add({ id: 'x' });
    expect(set.has({ id: 'x' })).toBe(true);
    expect(set.has({ id: 'missing' })).toBe(false);
    expect(set.remove({ id: 'x' })).toBe(1);
    expect(set.has({ id: 'x' })).toBe(false);

    const counter = new CRDTCounter(a.did);
    expect(() => counter.increment(-1)).toThrow('Use decrement()');
    expect(() => counter.decrement(-1)).toThrow('Amount must be non-negative');

    const listHigh = new CRDTList<string>(highDID);
    const listLow = new CRDTList<string>(lowDID);
    const elHigh = listHigh.append('from-high');
    const elLow = listLow.append('from-low');
    expect(elLow.clock).toBe(1);
    expect(elHigh.clock).toBe(1);

    // Same clock tie-breaking sorts deterministically by actorDID
    listHigh.merge(listLow.getSnapshot());
    listLow.merge(listHigh.getSnapshot());
    expect(listHigh.toArray()).toEqual(['from-low', 'from-high']);
    expect(listLow.toArray()).toEqual(['from-low', 'from-high']);

    // Remote deletion tombstone merges onto an already-known local element
    expect(listLow.deleteById(elLow.id)).toBe(true);
    expect(listLow.deleteById('does-not-exist')).toBe(false);
    listHigh.merge(listLow.getSnapshot());
    expect(listHigh.toArray()).toEqual(['from-high']);
  });

  it('verifyVerifiablePresentation enforces holder binding, disclosure binding & revocation gates', async () => {
    const issuer = createIdentity();
    const holder = createIdentity();
    const stranger = createIdentity();
    const revRegistry = new RevocationRegistry();

    const vc = issueVerifiableCredential({
      issuer,
      subjectDID: holder.did,
      claims: { role: 'medic', clearance: 3 },
    });
    const selForHolder = await issueSelectiveCredential({
      issuer,
      subjectDID: holder.did,
      claims: { role: 'medic', badge: 'A1' },
    });
    const disclosedForHolder = deriveDisclosedCredential(selForHolder, ['role']);

    const wrongHolderSel = await issueSelectiveCredential({
      issuer,
      subjectDID: stranger.did,
      claims: { role: 'observer' },
    });
    const disclosedWrongHolder = deriveDisclosedCredential(wrongHolderSel, ['role']);
    const wrongHolderVC = issueVerifiableCredential({
      issuer,
      subjectDID: stranger.did,
      claims: { role: 'observer' },
    });

    const vpValid = createVerifiablePresentation(holder, [vc, disclosedForHolder], 'chal-1');
    const ok = await verifyVerifiablePresentation(vpValid, 'chal-1', Date.now(), revRegistry);
    expect(ok.valid).toBe(true);
    expect(ok.disclosedClaims).toHaveLength(2);

    expect(
      (await verifyVerifiablePresentation({ ...vpValid, holder: 'not-a-did' }, 'chal-1')).reason
    ).toBe('Invalid holder DID');
    expect(
      (await verifyVerifiablePresentation(vpValid, 'wrong-chal')).reason
    ).toBe('Challenge mismatch');
    expect(
      (
        await verifyVerifiablePresentation(
          { ...vpValid, signature: 'tampered' },
          'chal-1'
        )
      ).reason
    ).toBe('Invalid holder presentation signature');

    const vpWrongSubjectDisclosed = createVerifiablePresentation(
      holder,
      [disclosedWrongHolder],
      'chal-2'
    );
    expect(
      (await verifyVerifiablePresentation(vpWrongSubjectDisclosed, 'chal-2')).reason
    ).toBe('Credential subject does not match VP holder');

    const vpWrongSubjectFull = createVerifiablePresentation(
      holder,
      [wrongHolderVC],
      'chal-3'
    );
    expect(
      (await verifyVerifiablePresentation(vpWrongSubjectFull, 'chal-3')).reason
    ).toBe('Credential subject does not match VP holder');

    // Tampered full VC and revoked disclosed VC
    const tamperedVC = { ...vc, signature: 'bad-sig' };
    const vpBadVC = createVerifiablePresentation(holder, [tamperedVC], 'chal-4');
    expect((await verifyVerifiablePresentation(vpBadVC, 'chal-4')).valid).toBe(false);

    const revEntry = createRevocationEntry(issuer, selForHolder.rootVC.id, 'lost-device');
    revRegistry.importEntries([revEntry]);
    expect(
      (await verifyVerifiablePresentation(vpValid, 'chal-1', Date.now(), revRegistry)).valid
    ).toBe(false);
  });

  it('EncryptedLocalStorage, GroupCharter, ForwardSecretSession & SocialRecovery reject tampered/invalid inputs', async () => {
    const backend = new MemoryStorageBackend();
    const storage = new EncryptedLocalStorage(backend);
    await storage.unlock('secret-pass');
    await backend.setItem('bad-rec', JSON.stringify({ v: 2, iv: 123 }));
    await expect(storage.get('bad-rec')).rejects.toThrow('Invalid encrypted record format');
    await storage.remove('bad-rec');
    expect(await storage.get('bad-rec')).toBeNull();

    const alice = createIdentity();
    const bob = createIdentity();
    const outsider = createIdentity();
    const { charter, groupKey } = createGroupCharter(alice, 'grp-1', [alice.did, bob.did]);
    const sealedMsg = encryptGroupMessage(charter, groupKey, alice, new TextEncoder().encode('hello'));
    expect(decryptGroupMessage(sealedMsg, groupKey, { ...charter, epoch: 99 })).toBeNull();
    expect(decryptGroupMessage({ ...sealedMsg, groupId: 'other' }, groupKey, charter)).toBeNull();
    expect(decryptGroupMessage(sealedMsg, groupKey, { ...charter, signature: 'forged' })).toBeNull();
    expect(decryptGroupMessage({ ...sealedMsg, ciphertext: '%%%bad%%%' }, groupKey)).toBeNull();
    const outsiderMsg = encryptGroupMessage(charter, groupKey, outsider, new TextEncoder().encode('intrude'));
    expect(decryptGroupMessage(outsiderMsg, groupKey, charter)).toBeNull();

    // Ratchet maxSkip exceeded and invalid base64 ciphertext
    const initA = await ForwardSecretSession.create(alice, bob.did, { maxSkip: 1 });
    const respB = await ForwardSecretSession.create(bob, alice.did, { maxSkip: 1 });
    const p1 = await initA.encrypt(new TextEncoder().encode('m1'));
    const p2 = await initA.encrypt(new TextEncoder().encode('m2'));
    const p3 = await initA.encrypt(new TextEncoder().encode('m3'));
    expect(p1.step).toBe(0);
    expect(p2.step).toBe(1);
    // Skipping steps 0,1 -> step 2 gap exceeds maxSkip=1
    expect(await respB.decrypt(p3)).toBeNull();
    // Out-of-order step 1 within skip window (steps 0..1)
    expect(await respB.decrypt(p2)).toBeInstanceOf(Uint8Array);
    // Corrupt nonce inside valid step 0 triggers catch / null
    expect(await respB.decrypt({ ...p1, nonce: 'bad-nonce' })).toBeNull();

    // Shamir + SocialRecovery guards
    expect(() => splitSecretShamir(new Uint8Array(), 3, 2)).toThrow('Secret must not be empty');
    expect(() => splitSecretShamir(new Uint8Array([1, 2]), 3.5, 2)).toThrow('integers');
    expect(() => splitSecretShamir(new Uint8Array([1, 2]), 2, 3)).toThrow('2 <= threshold');
    expect(() => combineSharesShamir([{ index: 1, dataBase64: 'AQ==' }])).toThrow('At least 2 shares');
    const shares32 = splitSecretShamir(naclRandom32(), 3, 2);
    expect(() => combineSharesShamir([shares32[0], shares32[0]])).toThrow('Invalid or duplicate share index');
    expect(() =>
      combineSharesShamir([shares32[0], { index: 2, dataBase64: 'AQA=' }])
    ).toThrow('Mismatched share lengths');

    expect(() => createSocialRecoveryBundle(alice, ['invalid-did', bob.did], 2)).toThrow('Invalid guardian DID');
    const g3 = createIdentity();
    const bundle = createSocialRecoveryBundle(alice, [bob.did, outsider.did, g3.did], 2);
    expect(verifySocialRecoveryBundle({ ...bundle, ownerDID: 'invalid' })).toBe(false);
    expect(unwrapGuardianShare({ ...bundle, signature: 'bad' }, bob)).toBeNull();
    expect(unwrapGuardianShare(bundle, alice)).toBeNull();
    expect(() => recoverIdentityFromShares({ ...bundle, signature: 'bad' }, shares32)).toThrow('Invalid recovery bundle');
    expect(() => recoverIdentityFromShares(bundle, [shares32[0]])).toThrow('Need at least');
    // Unrelated 32-byte shares produce a different DID -> triggers Recovered DID mismatch
    expect(() => recoverIdentityFromShares(bundle, shares32.slice(0, 2))).toThrow('Recovered DID does not match');
  });

  it('FileStorageBackend & IndexedDBStorageBackend cover corruption backups, remove, keys & upgrade creation', async () => {
    const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'pdt-storage-'));
    try {
      const jsonFile = path.join(tmpDir, 'vault.json');
      const backend = new FileStorageBackend(jsonFile);
      await backend.setItem('alpha', '1');
      await backend.setItem('beta', '2');
      expect(await backend.keys()).toEqual(['alpha', 'beta']);
      await backend.removeItem('alpha');
      expect(await backend.getItem('alpha')).toBeNull();
      expect(await backend.keys()).toEqual(['beta']);

      // Array JSON is invalid object structure -> triggers backup + throw
      const badStructFile = path.join(tmpDir, 'array.json');
      await fs.writeFile(badStructFile, JSON.stringify(['not', 'an', 'object']), 'utf8');
      const badBackend = new FileStorageBackend(badStructFile, { backupOnCorrupt: true });
      await expect(badBackend.getItem('any')).rejects.toThrow('Invalid storage file structure');
      const files = await fs.readdir(tmpDir);
      expect(files.some((f) => f.startsWith('array.json.corrupt.'))).toBe(true);

      // IndexedDB in-memory factory with upgrade creation, remove & keys
      const storeMap = new Map<string, string>();
      const createdStores: string[] = [];
      const mockIDBFactory: MinimalIDBFactory = {
        open() {
          const fakeDb = {
            objectStoreNames: { contains: () => false },
            createObjectStore(name: string) {
              createdStores.push(name);
            },
            transaction() {
              const mkReq = (fn: () => unknown) => {
                const req: Record<string, unknown> = {};
                queueMicrotask(() => {
                  req.result = fn();
                  if (typeof req.onsuccess === 'function') (req.onsuccess as () => void)();
                });
                return req;
              };
              return {
                objectStore() {
                  return {
                    get: (k: string) => mkReq(() => storeMap.get(k)),
                    put: (v: string, k: string) => mkReq(() => storeMap.set(k, v)),
                    delete: (k: string) => mkReq(() => storeMap.delete(k)),
                    getAllKeys: () => mkReq(() => Array.from(storeMap.keys())),
                  };
                },
              };
            },
          };
          const openReq: Record<string, unknown> = { result: fakeDb };
          queueMicrotask(() => {
            if (typeof openReq.onupgradeneeded === 'function') (openReq.onupgradeneeded as () => void)();
            if (typeof openReq.onsuccess === 'function') (openReq.onsuccess as () => void)();
          });
          return openReq as unknown as IDBOpenDBRequest;
        },
      };

      const idb = new IndexedDBStorageBackend('db1', 'kv', mockIDBFactory);
      await idb.setItem('k1', 'v1');
      expect(createdStores).toEqual(['kv']);
      expect(await idb.getItem('k1')).toBe('v1');
      expect(await idb.keys()).toEqual(['k1']);
      await idb.removeItem('k1');
      expect(await idb.getItem('k1')).toBeNull();
    } finally {
      await fs.rm(tmpDir, { recursive: true, force: true });
    }
  });
});

function naclRandom32(): Uint8Array {
  const b = new Uint8Array(32);
  for (let i = 0; i < 32; i++) b[i] = (i * 17 + 5) & 0xff;
  return b;
}
