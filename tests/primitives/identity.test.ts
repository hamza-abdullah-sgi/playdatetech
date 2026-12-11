import { describe, it, expect } from 'vitest';
import bs58 from 'bs58';
import nacl from 'tweetnacl';
import {
  ed25519PublicToX25519,
  ed25519SecretToX25519,
  publicKeyToDID,
  didToPublicKey,
  didToBoxPublicKey,
  isValidDID,
  createIdentity,
  exportIdentity,
  importIdentity,
  createKeyRotationProof,
  verifyKeyRotationProof,
} from '../../src/primitives/identity.js';

describe('identity.ts — Every Function & Edge Case', () => {
  describe('ed25519PublicToX25519', () => {
    it('converts a valid 32-byte Ed25519 public key to a 32-byte X25519 public key', () => {
      const kp = nacl.sign.keyPair();
      const xPub = ed25519PublicToX25519(kp.publicKey);
      expect(xPub).toBeInstanceOf(Uint8Array);
      expect(xPub.length).toBe(32);
    });

    it('matches nacl.box.keyPair.fromSecretKey when paired with ed25519SecretToX25519', () => {
      const kp = nacl.sign.keyPair();
      const xPub = ed25519PublicToX25519(kp.publicKey);
      const xSec = ed25519SecretToX25519(kp.secretKey);
      expect(xPub).toEqual(nacl.box.keyPair.fromSecretKey(xSec).publicKey);
    });

    it('throws for keys shorter or longer than 32 bytes', () => {
      expect(() => ed25519PublicToX25519(new Uint8Array(0))).toThrow();
      expect(() => ed25519PublicToX25519(new Uint8Array(31))).toThrow();
      expect(() => ed25519PublicToX25519(new Uint8Array(64))).toThrow();
    });
  });

  describe('ed25519SecretToX25519', () => {
    it('accepts both a 32-byte seed and a 64-byte expanded Ed25519 secret key identically', () => {
      const seed = new Uint8Array(32).fill(42);
      const kp = nacl.sign.keyPair.fromSeed(seed);
      const fromSeed = ed25519SecretToX25519(seed);
      const fromExpanded = ed25519SecretToX25519(kp.secretKey);
      expect(fromSeed).toEqual(fromExpanded);
      expect(fromSeed[0] & 7).toBe(0); // clamped low bits
      expect((fromSeed[31] & 128) === 0 && (fromSeed[31] & 64) === 64).toBe(true);
    });

    it('throws for invalid secret key lengths', () => {
      expect(() => ed25519SecretToX25519(new Uint8Array(0))).toThrow();
      expect(() => ed25519SecretToX25519(new Uint8Array(16))).toThrow();
      expect(() => ed25519SecretToX25519(new Uint8Array(33))).toThrow();
    });
  });

  describe('publicKeyToDID', () => {
    it('encodes a 32-byte Ed25519 public key into a did:key:z6Mk... string', () => {
      const kp = nacl.sign.keyPair();
      const did = publicKeyToDID(kp.publicKey);
      expect(did.startsWith('did:key:z6Mk')).toBe(true);
    });

    it('throws when public key length is not 32 bytes', () => {
      expect(() => publicKeyToDID(new Uint8Array(0))).toThrow();
      expect(() => publicKeyToDID(new Uint8Array(31))).toThrow();
      expect(() => publicKeyToDID(new Uint8Array(33))).toThrow();
    });
  });

  describe('didToPublicKey', () => {
    it('round-trips a valid did:key back to the exact 32-byte Ed25519 public key', () => {
      const kp = nacl.sign.keyPair();
      const did = publicKeyToDID(kp.publicKey);
      expect(didToPublicKey(did)).toEqual(kp.publicKey);
    });

    it('rejects non-did:key prefixes, wrong multicodec headers, and wrong payload lengths', () => {
      expect(() => didToPublicKey('')).toThrow();
      expect(() => didToPublicKey('did:web:example.com')).toThrow();
      expect(() => didToPublicKey('did:key:notz')).toThrow();
      // Wrong multicodec (0xec, 0x01 instead of 0xed, 0x01)
      const badCodec = new Uint8Array(34);
      badCodec[0] = 0xec;
      badCodec[1] = 0x01;
      expect(() => didToPublicKey(`did:key:z${bs58.encode(badCodec)}`)).toThrow();
      // Short length
      expect(() => didToPublicKey(`did:key:z${bs58.encode(new Uint8Array([0xed, 0x01, 1]))}`)).toThrow();
    });
  });

  describe('didToBoxPublicKey', () => {
    it('derives the matching X25519 public key directly from a DID', () => {
      const id = createIdentity();
      expect(didToBoxPublicKey(id.did)).toEqual(id.boxPublicKey);
    });

    it('throws on invalid DID', () => {
      expect(() => didToBoxPublicKey('did:key:bad')).toThrow();
    });
  });

  describe('isValidDID', () => {
    it('returns true for generated did:key identities', () => {
      expect(isValidDID(createIdentity().did)).toBe(true);
    });

    it('returns false for empty, malformed, wrong-prefix, and corrupted DIDs', () => {
      expect(isValidDID('')).toBe(false);
      expect(isValidDID('did:example:123')).toBe(false);
      expect(isValidDID('did:key:z111')).toBe(false);
    });
  });

  describe('createIdentity', () => {
    it('generates unique random identities when called without a seed', () => {
      const a = createIdentity();
      const b = createIdentity();
      expect(a.did).not.toBe(b.did);
      expect(a.edPublicKey.length).toBe(32);
      expect(a.edSecretKey.length).toBe(64);
      expect(a.boxPublicKey.length).toBe(32);
      expect(a.boxSecretKey.length).toBe(32);
    });

    it('generates identical keys when given the same 32-byte seed', () => {
      const seed = new Uint8Array(32).fill(9);
      const a = createIdentity(seed);
      const b = createIdentity(seed);
      expect(a.did).toBe(b.did);
      expect(a.boxPublicKey).toEqual(b.boxPublicKey);
      expect(a.boxSecretKey).toEqual(b.boxSecretKey);
    });
  });

  describe('exportIdentity & importIdentity', () => {
    it('serializes and restores all identity fields accurately', () => {
      const id = createIdentity();
      const exported = exportIdentity(id);
      expect(exported.version).toBe('1.0');
      const restored = importIdentity(exported);
      expect(restored).toEqual(id);
    });

    it('throws if exported DID does not match the exported Ed25519 public key', () => {
      const id = createIdentity();
      const other = createIdentity();
      const exported = exportIdentity(id);
      expect(() => importIdentity({ ...exported, did: other.did })).toThrow(/integrity/i);
    });
  });

  describe('createKeyRotationProof & verifyKeyRotationProof', () => {
    it('verifies a valid dual-signed key rotation proof', () => {
      const prev = createIdentity();
      const next = createIdentity();
      const proof = createKeyRotationProof(prev, next);
      expect(verifyKeyRotationProof(proof)).toBe(true);
    });

    it('rejects proofs with swapped DIDs, tampered timestamps, or corrupted signatures', () => {
      const prev = createIdentity();
      const next = createIdentity();
      const attacker = createIdentity();
      const proof = createKeyRotationProof(prev, next);

      expect(verifyKeyRotationProof({ ...proof, previousDID: attacker.did })).toBe(false);
      expect(verifyKeyRotationProof({ ...proof, newDID: attacker.did })).toBe(false);
      expect(verifyKeyRotationProof({ ...proof, timestamp: '1999-01-01T00:00:00.000Z' })).toBe(false);
      expect(verifyKeyRotationProof({ ...proof, previousSignature: 'bad' })).toBe(false);
      expect(verifyKeyRotationProof({ ...proof, newSignature: 'bad' })).toBe(false);
      expect(verifyKeyRotationProof({ ...proof, previousDID: 'invalid' })).toBe(false);
    });
  });
});
