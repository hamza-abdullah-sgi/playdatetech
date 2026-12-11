/**
 * PlayDateTech Multi-Hop Mesh Relay — Authenticated Onion Encryption
 *
 * Wraps a message in nested ephemeral X25519 sealed-box layers from inside out:
 * - Innermost layer: encrypted for final recipient, containing Ed25519-signed
 *   { senderDID, recipientDID, messageId, reversePath, payload } so no node can spoof senderDID.
 * - Intermediate hop layers: compact binary framing (no nested base64 blowup; ~117 B linear
 *   overhead per hop even at max 7-hop depth) with uniform bucket padding on inner & outer frames.
 */

import nacl from 'tweetnacl';
import naclUtil from 'tweetnacl-util';
import { didToBoxPublicKey, safeX25519Before, type BoxKeyPair, type PlayDateIdentity } from '../primitives/identity.js';
import { openSealedBox, signObject, verifyObjectWithDID, type SealedBoxPayload } from '../primitives/encryption.js';
import { padToBucket, unpadFromBucket } from './padding.js';

const { encodeBase64, decodeBase64 } = naclUtil;

// Compact binary sealed-box header: 'O' 'N' (2B) + ephPub (32B) + nonce (24B) + ciphertext
const BIN_MAGIC_0 = 0x4f;
const BIN_MAGIC_1 = 0x4e;
const BIN_HEADER_LEN = 2 + nacl.box.publicKeyLength + nacl.box.nonceLength; // 58 bytes

// Compact binary hop-layer framing: 'H' 'P' (2B) + uint16BE nextHopLen + nextHop UTF-8 + raw inner bytes
const HOP_MAGIC_0 = 0x48;
const HOP_MAGIC_1 = 0x50;

export interface OnionLayerData {
  type: 'hop' | 'final';
  nextHop?: string;
  senderDID?: string;
  recipientDID?: string;
  messageId?: string;
  reversePath?: string[];
  senderSignature?: string;
  inner: string; // base64 of next layer bytes or final payload bytes
}

export interface OnionPacket {
  sealed: SealedBoxPayload;
}

export interface BuildOnionOptions {
  messageId?: string;
  reversePath?: string[];
}

function sealBinaryBox(plaintext: Uint8Array, recipientBoxPublicKey: Uint8Array): Uint8Array {
  const ephemeral = nacl.box.keyPair();
  const sharedKey = safeX25519Before(recipientBoxPublicKey, ephemeral.secretKey);
  if (!sharedKey) {
    ephemeral.secretKey.fill(0);
    throw new Error('Invalid or low-order hop X25519 public key');
  }
  const nonce = nacl.randomBytes(nacl.box.nonceLength);
  const cipher = nacl.box.after(plaintext, nonce, sharedKey);
  sharedKey.fill(0);
  ephemeral.secretKey.fill(0);

  const out = new Uint8Array(BIN_HEADER_LEN + cipher.length);
  out[0] = BIN_MAGIC_0;
  out[1] = BIN_MAGIC_1;
  out.set(ephemeral.publicKey, 2);
  out.set(nonce, 2 + nacl.box.publicKeyLength);
  out.set(cipher, BIN_HEADER_LEN);
  return out;
}

function openBinaryOrJsonBox(raw: Uint8Array, recipientBoxSecretKey: Uint8Array): Uint8Array | null {
  if (raw.length > BIN_HEADER_LEN && raw[0] === BIN_MAGIC_0 && raw[1] === BIN_MAGIC_1) {
    const ephPub = raw.slice(2, 2 + nacl.box.publicKeyLength);
    const nonce = raw.slice(2 + nacl.box.publicKeyLength, BIN_HEADER_LEN);
    const cipher = raw.slice(BIN_HEADER_LEN);
    const sharedKey = safeX25519Before(ephPub, recipientBoxSecretKey);
    if (!sharedKey) return null;
    const opened = nacl.box.open.after(cipher, nonce, sharedKey);
    sharedKey.fill(0);
    return opened;
  }
  const sealed = JSON.parse(new TextDecoder().decode(raw)) as SealedBoxPayload;
  return openSealedBox(sealed, recipientBoxSecretKey);
}

function encodeBinaryHopLayer(nextHop: string, nextPayload: Uint8Array): Uint8Array {
  const hopBytes = new TextEncoder().encode(nextHop);
  const out = new Uint8Array(4 + hopBytes.length + nextPayload.length);
  out[0] = HOP_MAGIC_0;
  out[1] = HOP_MAGIC_1;
  out[2] = (hopBytes.length >> 8) & 0xff;
  out[3] = hopBytes.length & 0xff;
  out.set(hopBytes, 4);
  out.set(nextPayload, 4 + hopBytes.length);
  return out;
}

function buildFinalAuthCore(params: {
  senderDID: string;
  recipientDID: string;
  messageId?: string;
  reversePath?: string[];
  payloadHash: string;
}) {
  return {
    domain: 'pdt-onion-final-v2',
    senderDID: params.senderDID,
    recipientDID: params.recipientDID,
    ...(params.messageId !== undefined ? { messageId: params.messageId } : {}),
    ...(params.reversePath !== undefined ? { reversePath: params.reversePath } : {}),
    payloadHash: params.payloadHash,
  };
}

/**
 * Wrap plaintext payload in nested authenticated onion layers for `hopPath` = [hop1DID, ..., recipientDID].
 * Applies Ed25519 sender authentication on the innermost layer, binary O(H) hop framing,
 * and uniform fixed-bucket padding on the innermost and outermost frames.
 */
export function buildOnionPacket(
  payload: Uint8Array,
  hopPath: string[],
  sender: PlayDateIdentity,
  options: BuildOnionOptions = {}
): Uint8Array {
  if (hopPath.length === 0) {
    throw new Error('hopPath must contain at least the recipient DID');
  }

  const recipientDID = hopPath[hopPath.length - 1];
  const payloadBytes = payload instanceof Uint8Array ? payload : new Uint8Array(payload);
  const payloadHash = encodeBase64(nacl.hash(payloadBytes));

  const authCore = buildFinalAuthCore({
    senderDID: sender.did,
    recipientDID,
    messageId: options.messageId,
    reversePath: options.reversePath,
    payloadHash,
  });

  const finalLayer: OnionLayerData = {
    type: 'final',
    senderDID: sender.did,
    recipientDID,
    ...(options.messageId !== undefined ? { messageId: options.messageId } : {}),
    ...(options.reversePath !== undefined ? { reversePath: options.reversePath } : {}),
    senderSignature: signObject(authCore, sender.edSecretKey),
    inner: encodeBase64(payloadBytes),
  };

  const paddedFinal = padToBucket(new TextEncoder().encode(JSON.stringify(finalLayer)));
  let currentBytes = sealBinaryBox(paddedFinal, didToBoxPublicKey(recipientDID));

  // Wrap each intermediate hop from inside out using compact binary framing (linear ~117B/hop overhead)
  for (let i = hopPath.length - 2; i >= 0; i--) {
    const hopDID = hopPath[i];
    const nextHop = hopPath[i + 1];
    const hopFrame = encodeBinaryHopLayer(nextHop, currentBytes);
    currentBytes = sealBinaryBox(hopFrame, didToBoxPublicKey(hopDID));
  }

  return padToBucket(currentBytes);
}

export type UnwrappedOnionResult =
  | { isFinal: false; nextHop: string; nextPayload: Uint8Array }
  | {
      isFinal: true;
      senderDID: string;
      recipientDID: string;
      payload: Uint8Array;
      messageId?: string;
      reversePath?: string[];
    };

/**
 * Unwrap one onion layer using this device's X25519 box keypair.
 * Verifies Ed25519 sender signature (and optional expectedRecipientDID) on the final layer.
 * Returns null if decryption, padding, or sender authentication fails.
 */
export function unwrapOnionLayer(
  packetBytes: Uint8Array,
  deviceBoxKeys: BoxKeyPair,
  expectedRecipientDID?: string
): UnwrappedOnionResult | null {
  try {
    const rawOuter = unpadFromBucket(packetBytes) ?? packetBytes;
    const opened = openBinaryOrJsonBox(rawOuter, deviceBoxKeys.secretKey);
    if (!opened) return null;

    // Fast path: compact binary hop frame
    if (opened.length >= 5 && opened[0] === HOP_MAGIC_0 && opened[1] === HOP_MAGIC_1) {
      const hopLen = (opened[2] << 8) | opened[3];
      if (hopLen === 0 || 4 + hopLen >= opened.length) return null;
      const nextHop = new TextDecoder().decode(opened.slice(4, 4 + hopLen));
      const nextPayload = opened.slice(4 + hopLen);
      return { isFinal: false, nextHop, nextPayload };
    }

    const rawLayer = unpadFromBucket(opened) ?? opened;
    const layer = JSON.parse(new TextDecoder().decode(rawLayer)) as OnionLayerData;
    if (layer.type === 'final') {
      if (!layer.senderDID || !layer.recipientDID || !layer.senderSignature || typeof layer.inner !== 'string') {
        return null;
      }
      if (expectedRecipientDID && layer.recipientDID !== expectedRecipientDID) {
        return null;
      }
      const payload = decodeBase64(layer.inner);
      const payloadHash = encodeBase64(nacl.hash(payload));
      const authCore = buildFinalAuthCore({
        senderDID: layer.senderDID,
        recipientDID: layer.recipientDID,
        messageId: layer.messageId,
        reversePath: layer.reversePath,
        payloadHash,
      });
      if (!verifyObjectWithDID(authCore, layer.senderSignature, layer.senderDID)) {
        return null;
      }
      return {
        isFinal: true,
        senderDID: layer.senderDID,
        recipientDID: layer.recipientDID,
        payload,
        ...(layer.messageId !== undefined ? { messageId: layer.messageId } : {}),
        ...(layer.reversePath !== undefined ? { reversePath: layer.reversePath } : {}),
      };
    }

    return null;
  } catch {
    return null;
  }
}
