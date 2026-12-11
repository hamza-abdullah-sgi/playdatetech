import { describe, it, expect } from 'vitest';
import { createIdentity } from '../../src/primitives/identity.js';
import {
  encryptBytes,
  decryptBytes,
  encryptTextForDID,
  decryptTextFromDID,
  sealBox,
  openSealedBox,
  signBytes,
  verifyBytesWithDID,
  canonicalJson,
  signObject,
  verifyObjectWithDID,
} from '../../src/primitives/encryption.js';

describe('encryption.ts — Every Function & Edge Case', () => {
  describe('encryptBytes & decryptBytes', () => {
    it('encrypts and decrypts arbitrary binary payloads including empty Uint8Array', () => {
      const alice = createIdentity();
      const bob = createIdentity();

      const msg = new Uint8Array([0, 1, 2, 254, 255]);
      const enc = encryptBytes(msg, bob.boxPublicKey, alice.boxSecretKey);
      expect(decryptBytes(enc, alice.boxPublicKey, bob.boxSecretKey)).toEqual(msg);

      const emptyEnc = encryptBytes(new Uint8Array(0), bob.boxPublicKey, alice.boxSecretKey);
      expect(decryptBytes(emptyEnc, alice.boxPublicKey, bob.boxSecretKey)).toEqual(new Uint8Array(0));
    });

    it('returns null when wrong key, wrong nonce, or malformed base64 is provided', () => {
      const alice = createIdentity();
      const bob = createIdentity();
      const eve = createIdentity();

      const enc = encryptBytes(new Uint8Array([1, 2, 3]), bob.boxPublicKey, alice.boxSecretKey);
      expect(decryptBytes(enc, alice.boxPublicKey, eve.boxSecretKey)).toBeNull();
      expect(decryptBytes(enc, eve.boxPublicKey, bob.boxSecretKey)).toBeNull();
      expect(decryptBytes({ ciphertext: '!!!', nonce: enc.nonce }, alice.boxPublicKey, bob.boxSecretKey)).toBeNull();
    });
  });

  describe('encryptTextForDID & decryptTextFromDID', () => {
    it('encrypts and decrypts Unicode/emoji UTF-8 strings between DIDs', () => {
      const alice = createIdentity();
      const bob = createIdentity();

      const text = 'Playdate @ 10:30 AM — snacks & 🎈';
      const payload = encryptTextForDID(text, bob.did, alice.boxSecretKey);
      expect(decryptTextFromDID(payload, alice.did, bob.boxSecretKey)).toBe(text);
    });

    it('returns null on wrong recipient key and throws on invalid recipient DID', () => {
      const alice = createIdentity();
      const bob = createIdentity();
      const eve = createIdentity();

      expect(() => encryptTextForDID('hi', 'invalid-did', alice.boxSecretKey)).toThrow();
      const payload = encryptTextForDID('hi', bob.did, alice.boxSecretKey);
      expect(decryptTextFromDID(payload, alice.did, eve.boxSecretKey)).toBeNull();
    });
  });

  describe('sealBox & openSealedBox', () => {
    it('encrypts anonymously so recipient decrypts without knowing sender', () => {
      const bob = createIdentity();
      const bytes = new TextEncoder().encode('anonymous hop payload');
      const sealed = sealBox(bytes, bob.boxPublicKey);
      expect(openSealedBox(sealed, bob.boxSecretKey)).toEqual(bytes);
    });

    it('uses fresh ephemeral keys on each call and fails cleanly for wrong keys/tampered ciphertext', () => {
      const bob = createIdentity();
      const eve = createIdentity();
      const s1 = sealBox(new Uint8Array([1, 2]), bob.boxPublicKey);
      const s2 = sealBox(new Uint8Array([1, 2]), bob.boxPublicKey);
      expect(s1.ephemeralPublicKey).not.toBe(s2.ephemeralPublicKey);
      expect(openSealedBox(s1, eve.boxSecretKey)).toBeNull();
      expect(openSealedBox({ ...s1, ciphertext: 'corrupt' }, bob.boxSecretKey)).toBeNull();
    });
  });

  describe('signBytes & verifyBytesWithDID', () => {
    it('verifies valid detached Ed25519 signatures and rejects tampered bytes or wrong DID', () => {
      const alice = createIdentity();
      const bob = createIdentity();
      const data = new Uint8Array([10, 20, 30]);
      const sig = signBytes(data, alice.edSecretKey);

      expect(verifyBytesWithDID(data, sig, alice.did)).toBe(true);
      expect(verifyBytesWithDID(new Uint8Array([10, 20, 31]), sig, alice.did)).toBe(false);
      expect(verifyBytesWithDID(data, sig, bob.did)).toBe(false);
      expect(verifyBytesWithDID(data, 'invalid-base64', alice.did)).toBe(false);
      expect(verifyBytesWithDID(data, sig, 'bad-did')).toBe(false);
    });
  });

  describe('canonicalJson', () => {
    it('serializes primitives, nested objects, and arrays deterministically regardless of key insertion order', () => {
      expect(canonicalJson(null)).toBe('null');
      expect(canonicalJson(42)).toBe('42');
      expect(canonicalJson('abc')).toBe('"abc"');
      expect(canonicalJson([3, { z: 1, a: 2 }])).toBe('[3,{"a":2,"z":1}]');
      expect(canonicalJson({ b: 1, a: { d: 4, c: 3 } })).toBe(
        canonicalJson({ a: { c: 3, d: 4 }, b: 1 })
      );
    });
  });

  describe('signObject & verifyObjectWithDID', () => {
    it('verifies semantically identical objects with reordered keys and rejects mutations', () => {
      const alice = createIdentity();
      const bob = createIdentity();
      const sig = signObject({ z: 2, a: { y: true, x: 'ok' } }, alice.edSecretKey);

      expect(verifyObjectWithDID({ a: { x: 'ok', y: true }, z: 2 }, sig, alice.did)).toBe(true);
      expect(verifyObjectWithDID({ a: { x: 'no', y: true }, z: 2 }, sig, alice.did)).toBe(false);
      expect(verifyObjectWithDID({ a: { x: 'ok', y: true }, z: 2 }, sig, bob.did)).toBe(false);
    });
  });
});
