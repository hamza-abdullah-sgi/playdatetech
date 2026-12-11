/**
 * PlayDateTech — Deterministic Wire & Crypto Test Vectors (v1.2.1)
 *
 * Generates byte-accurate reference test vectors for did:key encoding,
 * derived X25519 keys, canonical JSON, Ed25519 signatures, authenticated onion
 * routing, Shamir GF(256) reconstruction, and fixed-bucket padding so third-party
 * implementations (Rust, Go, Swift, Python) verify wire interop.
 */

import naclUtil from 'tweetnacl-util';
import { buildOnionPacket, unwrapOnionLayer } from './mesh/onionEncryption.js';
import { padToBucket, unpadFromBucket } from './mesh/padding.js';
import { canonicalJson, signBytes, verifyBytesWithDID } from './primitives/encryption.js';
import { createIdentity } from './primitives/identity.js';
import { combineSharesShamir, splitSecretShamir } from './primitives/socialRecovery.js';

const { encodeBase64 } = naclUtil;

export interface PlayDateTestVectors {
  version: '1.2.1';
  seedHex: string;
  did: string;
  edPublicKeyBase64: string;
  boxPublicKeyBase64: string;
  canonicalJsonSample: string;
  sampleMessageUtf8: string;
  sampleSignatureBase64: string;
  signatureValid: boolean;
  paddedLength: number;
  unpaddedMatch: boolean;
  onionAuthenticatedRoundTrip: boolean;
  shamirRoundTripMatch: boolean;
}

export function generateTestVectors(): PlayDateTestVectors {
  const seed = new Uint8Array(32);
  for (let i = 0; i < 32; i++) seed[i] = i + 1;
  const seed2 = new Uint8Array(32);
  for (let i = 0; i < 32; i++) seed2[i] = 33 + i;

  const id = createIdentity(seed);
  const peer = createIdentity(seed2);
  const sampleMessageUtf8 = 'playdatetech-interop-vector-v1';
  const msgBytes = new TextEncoder().encode(sampleMessageUtf8);
  const sampleSignatureBase64 = signBytes(msgBytes, id.edSecretKey);
  const canonicalJsonSample = canonicalJson({ z: 1, omitted: undefined, a: [true, { b: 'ok' }] });
  const padded = padToBucket(msgBytes);
  const unpadded = unpadFromBucket(padded);

  const onion = buildOnionPacket(msgBytes, [peer.did], id, { messageId: 'vec-msg-1' });
  const unwrapped = unwrapOnionLayer(
    onion,
    { publicKey: peer.boxPublicKey, secretKey: peer.boxSecretKey },
    peer.did
  );

  const shares = splitSecretShamir(seed, 3, 2);
  const recoveredSeed = combineSharesShamir([shares[0], shares[2]]);
  const shamirRoundTripMatch =
    recoveredSeed.length === seed.length && recoveredSeed.every((b, idx) => b === seed[idx]);

  return {
    version: '1.2.1',
    seedHex: Array.from(seed)
      .map((b) => b.toString(16).padStart(2, '0'))
      .join(''),
    did: id.did,
    edPublicKeyBase64: encodeBase64(id.edPublicKey),
    boxPublicKeyBase64: encodeBase64(id.boxPublicKey),
    canonicalJsonSample,
    sampleMessageUtf8,
    sampleSignatureBase64,
    signatureValid: verifyBytesWithDID(msgBytes, sampleSignatureBase64, id.did),
    paddedLength: padded.length,
    unpaddedMatch:
      unpadded !== null && new TextDecoder().decode(unpadded) === sampleMessageUtf8,
    onionAuthenticatedRoundTrip:
      unwrapped !== null &&
      unwrapped.isFinal &&
      unwrapped.senderDID === id.did &&
      new TextDecoder().decode(unwrapped.payload) === sampleMessageUtf8,
    shamirRoundTripMatch,
  };
}
