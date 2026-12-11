/**
 * PlayDateTech — Double-Ratchet Forward-Secret & Post-Compromise Session
 *
 * Implements a Signal-style Double Ratchet combining:
 * 1. Directional symmetric HMAC-SHA256 chain key advancement per message (Forward Secrecy),
 * 2. Ephemeral X25519 Diffie-Hellman root key ratcheting on every peer turn and
 *    periodically every `dhRatchetInterval` messages (Post-Compromise Recovery),
 * 3. RFC 7748 contributory X25519 validation (rejects low-order / all-zero points),
 * 4. Full canonical packet-header authentication bound into per-message AEAD keys,
 * 5. Bounded out-of-order skipped message key storage across symmetric & DH epochs.
 */

import nacl from 'tweetnacl';
import naclUtil from 'tweetnacl-util';
import { canonicalJson } from './encryption.js';
import { didToBoxPublicKey, safeX25519Before, type PlayDateIdentity } from './identity.js';

const { decodeBase64, encodeBase64 } = naclUtil;

function u8(bytes: Uint8Array): Uint8Array {
  return bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
}

export const DEFAULT_DH_RATCHET_INTERVAL = 20;

export interface RatchetPacket {
  v: 1 | 2;
  senderDID: string;
  recipientDID: string;
  step: number;
  dhEpoch?: number;
  prevChainLen?: number;
  dhPublicKey?: string; // base64 ephemeral X25519 public key
  dhAcked?: string; // base64 peer ephemeral X25519 public key used for this DH epoch
  nonce: string; // base64
  ciphertext: string; // base64
}

export interface RatchetSessionState {
  v?: 1 | 2;
  localDID: string;
  remoteDID: string;
  sendChainKey: string; // base64 (32 bytes)
  recvChainKey: string; // base64 (32 bytes)
  sendStep: number;
  recvStep: number;
  prevSendChainLen?: number;
  skippedKeys: Array<[number, string] | [string, string]>; // legacy [step, b64] or ["epoch:step", b64]
  sendRootKey?: string;
  recvRootKey?: string;
  sendDhEpoch?: number;
  recvDhEpoch?: number;
  localDhKeys?: Array<{ pub: string; sec: string }>;
  activeLocalDhPub?: string;
  remoteDhPublicKey?: string | null;
  activeSendDhAcked?: string | null;
  needsSendDhRatchet?: boolean;
  dhRatchetInterval?: number;
}

export interface DhRatchetStats {
  sendDhEpoch: number;
  recvDhEpoch: number;
  localDhKeyCount: number;
  hasRemoteDhKey: boolean;
  currentLocalDhPublicKey: string;
}

async function hmacSha256(key: Uint8Array, data: Uint8Array): Promise<Uint8Array> {
  const cryptoKey = await globalThis.crypto.subtle.importKey(
    'raw',
    key as BufferSource,
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign']
  );
  const sig = await globalThis.crypto.subtle.sign('HMAC', cryptoKey, data as BufferSource);
  return new Uint8Array(sig);
}

async function kdfLabel(key: Uint8Array, label: string): Promise<Uint8Array> {
  return hmacSha256(key, new TextEncoder().encode(label));
}

async function kdfRoot(
  rootKey: Uint8Array,
  dhSecret: Uint8Array,
  directionTag: string
): Promise<{ nextRootKey: Uint8Array; nextChainKey: Uint8Array }> {
  const tagBytes = new TextEncoder().encode(directionTag);
  const input = new Uint8Array(dhSecret.length + tagBytes.length);
  input.set(dhSecret, 0);
  input.set(tagBytes, dhSecret.length);
  const prk = await hmacSha256(rootKey, input);
  const nextRootKey = await kdfLabel(prk, 'pdt-dr-root-v2');
  const nextChainKey = await kdfLabel(prk, 'pdt-dr-chain-v2');
  prk.fill(0);
  return { nextRootKey, nextChainKey };
}

function buildHeaderAuthContext(packet: Omit<RatchetPacket, 'nonce' | 'ciphertext'>): string {
  return canonicalJson({
    v: packet.v,
    senderDID: packet.senderDID,
    recipientDID: packet.recipientDID,
    step: packet.step,
    dhEpoch: packet.dhEpoch,
    prevChainLen: packet.prevChainLen,
    dhPublicKey: packet.dhPublicKey,
    dhAcked: packet.dhAcked,
  });
}

async function deriveAeadKey(
  messageKey: Uint8Array,
  packet: Omit<RatchetPacket, 'nonce' | 'ciphertext'>
): Promise<Uint8Array> {
  if (packet.v === 1) {
    return new Uint8Array(messageKey);
  }
  return kdfLabel(messageKey, `pdt-aead-v2:${buildHeaderAuthContext(packet)}`);
}

function skippedKeyId(epoch: number, step: number): string {
  return `${epoch}:${step}`;
}

export class ForwardSecretSession {
  readonly localDID: string;
  readonly remoteDID: string;
  private sendRootKey: Uint8Array;
  private recvRootKey: Uint8Array;
  private sendChainKey: Uint8Array;
  private recvChainKey: Uint8Array;
  private sendStep: number;
  private recvStep: number;
  private sendDhEpoch: number;
  private recvDhEpoch: number;
  private localDhKeys: Array<{ pub: string; keyPair: nacl.BoxKeyPair }>;
  private activeLocalDhPub: string;
  private remoteDhPublicKey: string | null;
  private activeSendDhAcked: string | null;
  private needsSendDhRatchet: boolean;
  private prevSendChainLen: number;
  private readonly maxSkip: number;
  private readonly maxTotalSkippedKeys: number;
  private readonly dhRatchetInterval: number;
  private skippedKeys = new Map<string, Uint8Array>();

  private constructor(params: {
    localDID: string;
    remoteDID: string;
    sendRootKey: Uint8Array;
    recvRootKey: Uint8Array;
    sendChainKey: Uint8Array;
    recvChainKey: Uint8Array;
    sendStep?: number;
    recvStep?: number;
    prevSendChainLen?: number;
    sendDhEpoch?: number;
    recvDhEpoch?: number;
    localDhKeys?: Array<{ pub: string; keyPair: nacl.BoxKeyPair }>;
    activeLocalDhPub?: string;
    remoteDhPublicKey?: string | null;
    activeSendDhAcked?: string | null;
    needsSendDhRatchet?: boolean;
    skippedKeys?: Array<[number, string] | [string, string]>;
    maxSkip?: number;
    dhRatchetInterval?: number;
  }) {
    this.localDID = params.localDID;
    this.remoteDID = params.remoteDID;
    this.sendRootKey = params.sendRootKey;
    this.recvRootKey = params.recvRootKey;
    this.sendChainKey = params.sendChainKey;
    this.recvChainKey = params.recvChainKey;
    this.sendStep = params.sendStep ?? 0;
    this.recvStep = params.recvStep ?? 0;
    this.prevSendChainLen = params.prevSendChainLen ?? 0;
    this.sendDhEpoch = params.sendDhEpoch ?? 0;
    this.recvDhEpoch = params.recvDhEpoch ?? 0;
    this.remoteDhPublicKey = params.remoteDhPublicKey ?? null;
    this.activeSendDhAcked = params.activeSendDhAcked ?? null;
    this.needsSendDhRatchet = params.needsSendDhRatchet ?? false;
    this.maxSkip = params.maxSkip ?? 50;
    this.maxTotalSkippedKeys = Math.max(this.maxSkip * 4, 200);
    this.dhRatchetInterval = Math.max(1, params.dhRatchetInterval ?? DEFAULT_DH_RATCHET_INTERVAL);

    if (params.localDhKeys && params.localDhKeys.length > 0) {
      this.localDhKeys = params.localDhKeys;
      this.activeLocalDhPub = params.activeLocalDhPub ?? params.localDhKeys[params.localDhKeys.length - 1].pub;
    } else {
      const kp = nacl.box.keyPair();
      const pub = encodeBase64(kp.publicKey);
      this.localDhKeys = [{ pub, keyPair: kp }];
      this.activeLocalDhPub = pub;
    }

    for (const [k, keyB64] of params.skippedKeys ?? []) {
      const normKey = typeof k === 'number' ? skippedKeyId(0, k) : k;
      this.addSkippedKey(normKey, decodeBase64(keyB64));
    }
  }

  /**
   * Initialize an offline-synchronized bilateral Double Ratchet session between two DIDs.
   */
  static async create(
    localIdentity: PlayDateIdentity,
    remoteDID: string,
    options: { maxSkip?: number; dhRatchetInterval?: number } = {}
  ): Promise<ForwardSecretSession> {
    if (localIdentity.did === remoteDID) {
      throw new Error('Cannot initialize ForwardSecretSession with self DID');
    }
    const remoteBoxPub = didToBoxPublicKey(remoteDID);
    const sharedRoot = safeX25519Before(remoteBoxPub, localIdentity.boxSecretKey);
    if (!sharedRoot) {
      throw new Error('Invalid or low-order remote X25519 public key');
    }

    // Deterministic ASCII code-point order (locale-independent across all OS/languages)
    const aFirst = localIdentity.did < remoteDID;
    const rootAB = await kdfLabel(sharedRoot, 'pdt-dr-root-ab-v2');
    const rootBA = await kdfLabel(sharedRoot, 'pdt-dr-root-ba-v2');
    const chainAB = await kdfLabel(sharedRoot, 'pdt-ratchet-ab-v1');
    const chainBA = await kdfLabel(sharedRoot, 'pdt-ratchet-ba-v1');
    sharedRoot.fill(0);

    return new ForwardSecretSession({
      localDID: localIdentity.did,
      remoteDID,
      sendRootKey: aFirst ? rootAB : rootBA,
      recvRootKey: aFirst ? rootBA : rootAB,
      sendChainKey: aFirst ? chainAB : chainBA,
      recvChainKey: aFirst ? chainBA : chainAB,
      maxSkip: options.maxSkip ?? 50,
      dhRatchetInterval: options.dhRatchetInterval ?? DEFAULT_DH_RATCHET_INTERVAL,
    });
  }

  private addSkippedKey(id: string, key: Uint8Array): void {
    while (this.skippedKeys.size >= this.maxTotalSkippedKeys) {
      const oldest = this.skippedKeys.keys().next().value!;
      this.skippedKeys.get(oldest)?.fill(0);
      this.skippedKeys.delete(oldest);
    }
    this.skippedKeys.set(id, key);
  }

  private async advanceChain(chainKey: Uint8Array): Promise<{ nextChainKey: Uint8Array; messageKey: Uint8Array }> {
    const messageKey = await kdfLabel(chainKey, 'msg');
    const nextChainKey = await kdfLabel(chainKey, 'chain');
    return { nextChainKey, messageKey };
  }

  private findLocalDhKeyPair(pubB64: string): nacl.BoxKeyPair | undefined {
    return this.localDhKeys.find((entry) => entry.pub === pubB64)?.keyPair;
  }

  private pruneLocalDhKeysBefore(ackedPubB64: string): void {
    const idx = this.localDhKeys.findIndex((entry) => entry.pub === ackedPubB64);
    if (idx > 0) {
      for (let i = 0; i < idx; i++) {
        this.localDhKeys[i].keyPair.secretKey.fill(0);
      }
      this.localDhKeys = this.localDhKeys.slice(idx);
    }
  }

  private directionLabel(senderDID: string, recipientDID: string): string {
    return `${senderDID}->${recipientDID}`;
  }

  /**
   * Perform an immediate ephemeral X25519 Diffie-Hellman ratchet step on the sending chain
   * if a peer ephemeral public key is known (or simply rotate the advertised ephemeral key if epoch 0).
   */
  async ratchetDH(): Promise<boolean> {
    const freshKp = nacl.box.keyPair();
    const freshPub = encodeBase64(freshKp.publicKey);
    this.localDhKeys.push({ pub: freshPub, keyPair: freshKp });
    if (this.localDhKeys.length > 4) {
      const evicted = this.localDhKeys.slice(0, this.localDhKeys.length - 4);
      for (const e of evicted) e.keyPair.secretKey.fill(0);
      this.localDhKeys = this.localDhKeys.slice(-4);
    }
    this.activeLocalDhPub = freshPub;

    if (!this.remoteDhPublicKey) {
      return false;
    }

    const remotePubBytes = u8(decodeBase64(this.remoteDhPublicKey));
    const dhOut = safeX25519Before(remotePubBytes, freshKp.secretKey);
    if (!dhOut) {
      return false;
    }
    const { nextRootKey, nextChainKey } = await kdfRoot(
      this.sendRootKey,
      dhOut,
      this.directionLabel(this.localDID, this.remoteDID)
    );
    dhOut.fill(0);
    this.sendRootKey.fill(0);
    this.sendChainKey.fill(0);

    this.prevSendChainLen = this.sendStep;
    this.sendRootKey = nextRootKey;
    this.sendChainKey = nextChainKey;
    this.sendStep = 0;
    this.sendDhEpoch += 1;
    this.activeSendDhAcked = this.remoteDhPublicKey;
    this.needsSendDhRatchet = false;
    return true;
  }

  getDhRatchetStats(): DhRatchetStats {
    return {
      sendDhEpoch: this.sendDhEpoch,
      recvDhEpoch: this.recvDhEpoch,
      localDhKeyCount: this.localDhKeys.length,
      hasRemoteDhKey: this.remoteDhPublicKey !== null,
      currentLocalDhPublicKey: this.activeLocalDhPub,
    };
  }

  /**
   * Encrypt plaintext, triggering an ephemeral X25519 DH ratchet step on peer turn changes
   * or periodically every `dhRatchetInterval` messages, authenticating the full packet header.
   */
  async encrypt(plaintext: Uint8Array): Promise<RatchetPacket> {
    if (this.remoteDhPublicKey && (this.needsSendDhRatchet || this.sendStep >= this.dhRatchetInterval)) {
      await this.ratchetDH();
    }

    const step = this.sendStep;
    const { nextChainKey, messageKey } = await this.advanceChain(this.sendChainKey);
    this.sendChainKey.fill(0);
    this.sendChainKey = nextChainKey;
    this.sendStep = step + 1;

    const header: Omit<RatchetPacket, 'nonce' | 'ciphertext'> = {
      v: 2,
      senderDID: this.localDID,
      recipientDID: this.remoteDID,
      step,
      dhEpoch: this.sendDhEpoch,
      prevChainLen: this.prevSendChainLen,
      dhPublicKey: this.activeLocalDhPub,
      ...(this.activeSendDhAcked ? { dhAcked: this.activeSendDhAcked } : {}),
    };

    const aeadKey = await deriveAeadKey(messageKey, header);
    messageKey.fill(0);
    const nonce = nacl.randomBytes(nacl.secretbox.nonceLength);
    const ciphertext = nacl.secretbox(u8(plaintext), nonce, aeadKey);
    aeadKey.fill(0);

    return {
      ...header,
      nonce: encodeBase64(nonce),
      ciphertext: encodeBase64(ciphertext),
    };
  }

  /**
   * Decrypt an incoming RatchetPacket across DH epochs and symmetric chains atomically:
   * header fields are authenticated via the per-message AEAD key, low-order X25519 keys are
   * rejected, and state is ONLY committed if AEAD decryption succeeds.
   */
  async decrypt(packet: RatchetPacket): Promise<Uint8Array | null> {
    if (
      (packet.v !== 1 && packet.v !== 2) ||
      packet.senderDID !== this.remoteDID ||
      packet.recipientDID !== this.localDID ||
      !Number.isInteger(packet.step) ||
      packet.step < 0
    ) {
      return null;
    }

    const packetEpoch = packet.v === 1 ? 0 : (packet.dhEpoch ?? 0);
    if (!Number.isInteger(packetEpoch) || packetEpoch < 0) {
      return null;
    }

    // Pre-validate advertised DH key format & non-degeneracy if present
    let validatedRemoteDhPub: string | null = null;
    if (packet.dhPublicKey !== undefined) {
      if (typeof packet.dhPublicKey !== 'string') return null;
      let pubBytes: Uint8Array;
      try {
        pubBytes = u8(decodeBase64(packet.dhPublicKey));
      } catch {
        return null;
      }
      if (pubBytes.length !== nacl.box.publicKeyLength) return null;
      const probeKey = this.localDhKeys[this.localDhKeys.length - 1].keyPair.secretKey;
      const probeShared = safeX25519Before(pubBytes, probeKey);
      if (!probeShared) return null; // Reject low-order / all-zero X25519 points
      probeShared.fill(0);
      validatedRemoteDhPub = packet.dhPublicKey;
    }

    let messageKey: Uint8Array | undefined;
    let usedSkippedKeyId: string | null = null;
    const newlySkipped: Array<[string, Uint8Array]> = [];
    let nextRecvRootKey = this.recvRootKey;
    let nextRecvChainKey = this.recvChainKey;
    let nextRecvStep = this.recvStep;
    let nextRecvDhEpoch = this.recvDhEpoch;
    let ackedLocalPubToPrune: string | null = null;

    const skipKey = skippedKeyId(packetEpoch, packet.step);

    if (this.skippedKeys.has(skipKey)) {
      messageKey = this.skippedKeys.get(skipKey);
      usedSkippedKeyId = skipKey;
    } else if (packetEpoch < this.recvDhEpoch) {
      return null; // Replay / unskipped old DH epoch
    } else if (packetEpoch > this.recvDhEpoch) {
      if (packetEpoch !== this.recvDhEpoch + 1 || !validatedRemoteDhPub || !packet.dhAcked) {
        return null;
      }
      const ackedKp = this.findLocalDhKeyPair(packet.dhAcked);
      if (!ackedKp) {
        return null;
      }

      const prevLen = packet.prevChainLen ?? this.recvStep;
      if (!Number.isInteger(prevLen) || prevLen < this.recvStep || prevLen - this.recvStep > this.maxSkip) {
        return null;
      }
      let prevChain = this.recvChainKey;
      for (let s = this.recvStep; s < prevLen; s++) {
        const stepped = await this.advanceChain(prevChain);
        newlySkipped.push([skippedKeyId(this.recvDhEpoch, s), stepped.messageKey]);
        prevChain = stepped.nextChainKey;
      }

      const remotePubBytes = u8(decodeBase64(validatedRemoteDhPub));
      const dhOut = safeX25519Before(remotePubBytes, ackedKp.secretKey);
      if (!dhOut) {
        return null;
      }
      const rootOut = await kdfRoot(
        this.recvRootKey,
        dhOut,
        this.directionLabel(this.remoteDID, this.localDID)
      );
      dhOut.fill(0);

      if (packet.step > this.maxSkip) {
        return null;
      }
      let newChain = rootOut.nextChainKey;
      for (let s = 0; s < packet.step; s++) {
        const stepped = await this.advanceChain(newChain);
        newlySkipped.push([skippedKeyId(packetEpoch, s), stepped.messageKey]);
        newChain = stepped.nextChainKey;
      }
      const target = await this.advanceChain(newChain);

      nextRecvRootKey = rootOut.nextRootKey;
      nextRecvChainKey = target.nextChainKey;
      nextRecvStep = packet.step + 1;
      nextRecvDhEpoch = packetEpoch;
      ackedLocalPubToPrune = packet.dhAcked;
      messageKey = target.messageKey;
    } else if (packet.step < this.recvStep) {
      return null; // Replay of an already-consumed step in current epoch
    } else {
      const gap = packet.step - this.recvStep;
      if (gap > this.maxSkip) {
        return null;
      }

      let tempChain = this.recvChainKey;
      for (let s = this.recvStep; s < packet.step; s++) {
        const stepped = await this.advanceChain(tempChain);
        newlySkipped.push([skippedKeyId(this.recvDhEpoch, s), stepped.messageKey]);
        tempChain = stepped.nextChainKey;
      }
      const target = await this.advanceChain(tempChain);
      nextRecvChainKey = target.nextChainKey;
      nextRecvStep = packet.step + 1;
      messageKey = target.messageKey;
    }

    if (!messageKey) return null;

    const { nonce: _n, ciphertext: _c, ...header } = packet;
    const aeadKey = await deriveAeadKey(messageKey, header);
    let opened: Uint8Array | null;
    try {
      opened = nacl.secretbox.open(u8(decodeBase64(packet.ciphertext)), u8(decodeBase64(packet.nonce)), aeadKey);
    } catch {
      aeadKey.fill(0);
      return null;
    }
    aeadKey.fill(0);
    if (!opened) return null;

    // Commit state transitions atomically ONLY after AEAD authentication succeeds
    if (usedSkippedKeyId !== null) {
      this.skippedKeys.get(usedSkippedKeyId)?.fill(0);
      this.skippedKeys.delete(usedSkippedKeyId);
    } else {
      messageKey.fill(0);
    }
    for (const [k, mk] of newlySkipped) {
      this.addSkippedKey(k, mk);
    }
    if (ackedLocalPubToPrune !== null) {
      this.pruneLocalDhKeysBefore(ackedLocalPubToPrune);
    }
    this.recvRootKey = nextRecvRootKey;
    this.recvChainKey = nextRecvChainKey;
    this.recvStep = nextRecvStep;
    this.recvDhEpoch = nextRecvDhEpoch;

    if (validatedRemoteDhPub && validatedRemoteDhPub !== this.remoteDhPublicKey) {
      this.remoteDhPublicKey = validatedRemoteDhPub;
      this.needsSendDhRatchet = true;
    }

    return new Uint8Array(opened);
  }

  exportState(): RatchetSessionState {
    return {
      v: 2,
      localDID: this.localDID,
      remoteDID: this.remoteDID,
      sendChainKey: encodeBase64(this.sendChainKey),
      recvChainKey: encodeBase64(this.recvChainKey),
      sendStep: this.sendStep,
      recvStep: this.recvStep,
      prevSendChainLen: this.prevSendChainLen,
      skippedKeys: Array.from(this.skippedKeys.entries()).map(([s, k]) => [s, encodeBase64(k)]),
      sendRootKey: encodeBase64(this.sendRootKey),
      recvRootKey: encodeBase64(this.recvRootKey),
      sendDhEpoch: this.sendDhEpoch,
      recvDhEpoch: this.recvDhEpoch,
      localDhKeys: this.localDhKeys.map((entry) => ({
        pub: entry.pub,
        sec: encodeBase64(entry.keyPair.secretKey),
      })),
      activeLocalDhPub: this.activeLocalDhPub,
      remoteDhPublicKey: this.remoteDhPublicKey,
      activeSendDhAcked: this.activeSendDhAcked,
      needsSendDhRatchet: this.needsSendDhRatchet,
      dhRatchetInterval: this.dhRatchetInterval,
    };
  }

  static importState(state: RatchetSessionState, maxSkip = 50): ForwardSecretSession {
    const localDhKeys = state.localDhKeys?.map((entry) => ({
      pub: entry.pub,
      keyPair: {
        publicKey: decodeBase64(entry.pub),
        secretKey: decodeBase64(entry.sec),
      },
    }));

    return new ForwardSecretSession({
      localDID: state.localDID,
      remoteDID: state.remoteDID,
      sendRootKey: decodeBase64(state.sendRootKey ?? state.sendChainKey),
      recvRootKey: decodeBase64(state.recvRootKey ?? state.recvChainKey),
      sendChainKey: decodeBase64(state.sendChainKey),
      recvChainKey: decodeBase64(state.recvChainKey),
      sendStep: state.sendStep,
      recvStep: state.recvStep,
      prevSendChainLen: state.prevSendChainLen ?? 0,
      sendDhEpoch: state.sendDhEpoch ?? 0,
      recvDhEpoch: state.recvDhEpoch ?? 0,
      localDhKeys,
      activeLocalDhPub: state.activeLocalDhPub,
      remoteDhPublicKey: state.remoteDhPublicKey ?? null,
      activeSendDhAcked: state.activeSendDhAcked ?? null,
      needsSendDhRatchet: state.needsSendDhRatchet ?? false,
      skippedKeys: state.skippedKeys,
      maxSkip,
      dhRatchetInterval: state.dhRatchetInterval,
    });
  }
}
