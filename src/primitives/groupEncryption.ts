/**
 * PlayDateTech — Decentralized Group E2E Encryption & Membership Epoch Rotation
 *
 * Enables private multi-party encrypted channels without central key servers:
 * an admin generates a 32-byte shared symmetric key (`secretbox`), seals it
 * per-member via X25519 ephemeral sealed boxes, signs the charter with Ed25519,
 * and increments the epoch with a fresh key when members are added or removed.
 */

import nacl from 'tweetnacl';
import naclUtil from 'tweetnacl-util';
const { decodeBase64, encodeBase64 } = naclUtil;

function u8(bytes: Uint8Array): Uint8Array {
  return bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
}
import { openSealedBox, sealBox, signObject, verifyObjectWithDID, type SealedBoxPayload } from './encryption.js';
import { didToBoxPublicKey, isValidDID, type PlayDateIdentity } from './identity.js';

export interface GroupCharter {
  groupId: string;
  epoch: number;
  adminDID: string;
  memberDIDs: string[];
  wrappedKeys: Record<string, SealedBoxPayload>;
  timestamp: string;
  signature: string;
}

export interface GroupEncryptedMessage {
  groupId: string;
  epoch: number;
  senderDID: string;
  nonce: string;
  ciphertext: string;
  timestamp: string;
  signature: string;
}

function buildCharterPayload(
  groupId: string,
  epoch: number,
  adminDID: string,
  memberDIDs: string[],
  timestamp: string
): { charter: GroupCharter; rawGroupKey: Uint8Array } {
  const uniqueMembers = Array.from(new Set([adminDID, ...memberDIDs]));
  const rawGroupKey = nacl.randomBytes(nacl.secretbox.keyLength);
  const wrappedKeys: Record<string, SealedBoxPayload> = {};

  for (const did of uniqueMembers) {
    if (!isValidDID(did)) {
      throw new Error(`Invalid group member DID: ${did}`);
    }
    wrappedKeys[did] = sealBox(rawGroupKey, didToBoxPublicKey(did));
  }

  return {
    rawGroupKey,
    charter: {
      groupId,
      epoch,
      adminDID,
      memberDIDs: uniqueMembers,
      wrappedKeys,
      timestamp,
      signature: '',
    },
  };
}

/**
 * Create a new signed group charter with an initial shared key wrapped for every member DID.
 */
export function createGroupCharter(
  admin: PlayDateIdentity,
  groupId: string,
  memberDIDs: string[]
): { charter: GroupCharter; groupKey: Uint8Array } {
  const { charter, rawGroupKey } = buildCharterPayload(
    groupId,
    1,
    admin.did,
    memberDIDs,
    new Date().toISOString()
  );
  const { signature: _, ...unsigned } = charter;
  charter.signature = signObject(unsigned, admin.edSecretKey);
  return { charter, groupKey: rawGroupKey };
}

/**
 * Rotate a group's symmetric key and bump its epoch (used after member removal or scheduled rotation).
 */
export function rotateGroupCharter(
  previousCharter: GroupCharter,
  admin: PlayDateIdentity,
  nextMemberDIDs: string[]
): { charter: GroupCharter; groupKey: Uint8Array } {
  if (!verifyGroupCharter(previousCharter) || previousCharter.adminDID !== admin.did) {
    throw new Error('Only the verified group admin can rotate the group charter');
  }
  const { charter, rawGroupKey } = buildCharterPayload(
    previousCharter.groupId,
    previousCharter.epoch + 1,
    admin.did,
    nextMemberDIDs,
    new Date().toISOString()
  );
  const { signature: _, ...unsigned } = charter;
  charter.signature = signObject(unsigned, admin.edSecretKey);
  return { charter, groupKey: rawGroupKey };
}

export function verifyGroupCharter(charter: GroupCharter): boolean {
  if (
    !charter ||
    typeof charter !== 'object' ||
    !Number.isInteger(charter.epoch) ||
    charter.epoch < 1 ||
    !Array.isArray(charter.memberDIDs) ||
    !charter.memberDIDs.includes(charter.adminDID) ||
    !charter.wrappedKeys ||
    !charter.memberDIDs.every((did) => Object.prototype.hasOwnProperty.call(charter.wrappedKeys, did))
  ) {
    return false;
  }
  const { signature, ...unsigned } = charter;
  return verifyObjectWithDID(unsigned, signature, charter.adminDID);
}

/**
 * Unwrap a member's copy of the symmetric group key from a verified charter.
 */
export function unwrapGroupKey(charter: GroupCharter, member: PlayDateIdentity): Uint8Array | null {
  if (!verifyGroupCharter(charter)) return null;
  const wrapped = charter.wrappedKeys[member.did];
  if (!wrapped) return null;
  const opened = openSealedBox(wrapped, member.boxSecretKey);
  return opened ? new Uint8Array(opened) : null;
}

/**
 * Encrypt and sign a group payload under the group's epoch symmetric key.
 */
export function encryptGroupMessage(
  charter: Pick<GroupCharter, 'groupId' | 'epoch'>,
  groupKey: Uint8Array,
  sender: PlayDateIdentity,
  plaintext: Uint8Array
): GroupEncryptedMessage {
  const nonce = nacl.randomBytes(nacl.secretbox.nonceLength);
  const ciphertext = nacl.secretbox(u8(plaintext), nonce, u8(groupKey));
  const unsigned = {
    groupId: charter.groupId,
    epoch: charter.epoch,
    senderDID: sender.did,
    nonce: encodeBase64(nonce),
    ciphertext: encodeBase64(ciphertext),
    timestamp: new Date().toISOString(),
  };
  return {
    ...unsigned,
    signature: signObject(unsigned, sender.edSecretKey),
  };
}

/**
 * Verify sender signature and decrypt a group message using the epoch key (returns null if forged or wrong epoch/key).
 */
export function decryptGroupMessage(
  message: GroupEncryptedMessage,
  groupKey: Uint8Array,
  expectedCharter?: GroupCharter
): Uint8Array | null {
  const { signature, ...unsigned } = message;
  if (!verifyObjectWithDID(unsigned, signature, message.senderDID)) {
    return null;
  }
  if (expectedCharter) {
    if (
      !verifyGroupCharter(expectedCharter) ||
      message.groupId !== expectedCharter.groupId ||
      message.epoch !== expectedCharter.epoch ||
      !expectedCharter.memberDIDs.includes(message.senderDID)
    ) {
      return null;
    }
  }
  try {
    const opened = nacl.secretbox.open(
      u8(decodeBase64(message.ciphertext)),
      u8(decodeBase64(message.nonce)),
      u8(groupKey)
    );
    return opened ? new Uint8Array(opened) : null;
  } catch {
    return null;
  }
}
