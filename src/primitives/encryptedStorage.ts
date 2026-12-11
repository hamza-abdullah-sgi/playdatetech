/**
 * PlayDateTech Primitive 06 — Encrypted Local Storage (Custody)
 *
 * Encrypts all stored records at rest using AES-256-GCM with a key derived via
 * PBKDF2-SHA256 from the user's DID/secret material. Works in both browser and Node.
 */

import naclUtil from 'tweetnacl-util';
const { encodeBase64, decodeBase64 } = naclUtil;

export interface StorageBackend {
  getItem(key: string): Promise<string | null> | string | null;
  setItem(key: string, value: string): Promise<void> | void;
  removeItem(key: string): Promise<void> | void;
  keys?(): Promise<string[]> | string[];
}

export class MemoryStorageBackend implements StorageBackend {
  private map = new Map<string, string>();
  getItem(key: string): string | null {
    return this.map.get(key) ?? null;
  }
  setItem(key: string, value: string): void {
    this.map.set(key, value);
  }
  removeItem(key: string): void {
    this.map.delete(key);
  }
  keys(): string[] {
    return Array.from(this.map.keys());
  }
}

interface EncryptedRecord {
  v: 1;
  iv: string;
  ct: string;
}

interface StoredSaltMetadata {
  v: 1;
  salt: string;
  iterations: number;
}

export class EncryptedLocalStorage {
  private backend: StorageBackend;
  private key: CryptoKey | null = null;
  private saltKey = '__pdt_storage_salt__';
  private iterations: number;

  constructor(backend: StorageBackend = new MemoryStorageBackend(), iterations = 100_000) {
    this.backend = backend;
    this.iterations = iterations;
  }

  private buildAad(key: string): Uint8Array {
    return new TextEncoder().encode(`pdt-vault-v1:${key}`);
  }

  /**
   * Derive the AES-256-GCM storage key from a secret (e.g., DID secret key or passphrase).
   */
  async unlock(secret: string | Uint8Array): Promise<void> {
    const subtle = globalThis.crypto.subtle;
    const rawSalt = await this.backend.getItem(this.saltKey);
    let salt: Uint8Array;
    let iterations = this.iterations;
    if (!rawSalt) {
      salt = globalThis.crypto.getRandomValues(new Uint8Array(16));
      const meta: StoredSaltMetadata = { v: 1, salt: encodeBase64(salt), iterations };
      await this.backend.setItem(this.saltKey, JSON.stringify(meta));
    } else if (rawSalt.startsWith('{')) {
      const meta = JSON.parse(rawSalt) as StoredSaltMetadata;
      salt = decodeBase64(meta.salt);
      iterations = meta.iterations;
    } else {
      salt = decodeBase64(rawSalt);
    }

    const rawSecret = typeof secret === 'string' ? new TextEncoder().encode(secret) : secret;
    const baseKey = await subtle.importKey('raw', rawSecret as BufferSource, 'PBKDF2', false, [
      'deriveKey',
    ]);

    this.key = await subtle.deriveKey(
      {
        name: 'PBKDF2',
        salt: salt as BufferSource,
        iterations,
        hash: 'SHA-256',
      },
      baseKey,
      { name: 'AES-GCM', length: 256 },
      false,
      ['encrypt', 'decrypt']
    );
  }

  lock(): void {
    this.key = null;
  }

  isUnlocked(): boolean {
    return this.key !== null;
  }

  async set<T>(key: string, value: T): Promise<void> {
    if (!this.key) throw new Error('Storage is locked');
    if (key === this.saltKey) throw new Error('Reserved storage metadata key');
    if (value === undefined) throw new Error('Cannot store undefined value');
    const iv = globalThis.crypto.getRandomValues(new Uint8Array(12));
    const plaintext = new TextEncoder().encode(JSON.stringify(value));
    const ciphertext = await globalThis.crypto.subtle.encrypt(
      { name: 'AES-GCM', iv: iv as BufferSource, additionalData: this.buildAad(key) as BufferSource },
      this.key,
      plaintext as BufferSource
    );
    const record: EncryptedRecord = {
      v: 1,
      iv: encodeBase64(iv),
      ct: encodeBase64(new Uint8Array(ciphertext)),
    };
    await this.backend.setItem(key, JSON.stringify(record));
  }

  async get<T = unknown>(key: string): Promise<T | null> {
    if (!this.key) throw new Error('Storage is locked');
    const raw = await this.backend.getItem(key);
    if (!raw) return null;
    const record = JSON.parse(raw) as EncryptedRecord;
    if (!record || record.v !== 1 || typeof record.iv !== 'string' || typeof record.ct !== 'string') {
      throw new Error(`Invalid encrypted record format for key: ${key}`);
    }
    const iv = decodeBase64(record.iv);
    const ct = decodeBase64(record.ct);
    const decrypted = await globalThis.crypto.subtle.decrypt(
      { name: 'AES-GCM', iv: iv as BufferSource, additionalData: this.buildAad(key) as BufferSource },
      this.key,
      ct as BufferSource
    );
    return JSON.parse(new TextDecoder().decode(decrypted)) as T;
  }

  async remove(key: string): Promise<void> {
    if (!this.key) throw new Error('Storage is locked');
    if (key === this.saltKey) throw new Error('Reserved storage metadata key');
    await this.backend.removeItem(key);
  }
}
