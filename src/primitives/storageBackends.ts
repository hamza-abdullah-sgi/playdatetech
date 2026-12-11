/**
 * PlayDateTech — Durable Storage Backends for EncryptedLocalStorage
 *
 * Pure-software persistence adapters without native mobile plugins:
 * - FileStorageBackend (Node `fs/promises`, loaded dynamically so browser bundles stay clean)
 * - IndexedDBStorageBackend (standard browser IndexedDB API, injectable for testing)
 */

import type { StorageBackend } from './encryptedStorage.js';

/**
 * Node filesystem JSON key-value StorageBackend.
 * Dynamically imports `node:fs/promises` and `node:path` so ESM browser bundles never fail static imports.
 */
export class FileStorageBackend implements StorageBackend {
  private filePath: string;
  private cache: Record<string, string> | null = null;
  private backupOnCorrupt: boolean;
  private opQueue: Promise<unknown> = Promise.resolve();

  constructor(filePath: string, options: { backupOnCorrupt?: boolean } = {}) {
    this.filePath = filePath;
    this.backupOnCorrupt = options.backupOnCorrupt ?? true;
  }

  private enqueue<T>(fn: () => Promise<T>): Promise<T> {
    const next = this.opQueue.then(fn, fn);
    this.opQueue = next.then(
      () => undefined,
      () => undefined
    );
    return next;
  }

  private async ensureLoaded(): Promise<Record<string, string>> {
    if (this.cache) return this.cache;
    const fs = await import('node:fs/promises');
    let raw: string;
    try {
      raw = await fs.readFile(this.filePath, 'utf8');
    } catch (err) {
      const code = (err as { code?: string } | null)?.code;
      if (code === 'ENOENT') {
        this.cache = {};
        return this.cache;
      }
      throw err instanceof Error ? err : new Error(String(err));
    }

    let parsed: unknown;
    try {
      parsed = JSON.parse(raw);
    } catch (parseErr) {
      if (this.backupOnCorrupt) {
        const backupPath = `${this.filePath}.corrupt.${Date.now()}`;
        await fs.copyFile(this.filePath, backupPath).catch(() => {});
      }
      throw new Error(
        `Corrupt storage file at ${this.filePath}: ${parseErr instanceof Error ? parseErr.message : String(parseErr)}`
      );
    }

    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      if (this.backupOnCorrupt) {
        const backupPath = `${this.filePath}.corrupt.${Date.now()}`;
        await fs.copyFile(this.filePath, backupPath).catch(() => {});
      }
      throw new Error(`Invalid storage file structure at ${this.filePath}`);
    }

    this.cache = parsed as Record<string, string>;
    return this.cache;
  }

  private async flush(): Promise<void> {
    const fs = await import('node:fs/promises');
    const path = await import('node:path');
    await fs.mkdir(path.dirname(this.filePath), { recursive: true });
    const tmpPath = `${this.filePath}.${globalThis.crypto.randomUUID()}.tmp`;
    await fs.writeFile(tmpPath, JSON.stringify(this.cache ?? {}, null, 2), { encoding: 'utf8', mode: 0o600 });
    await fs.rename(tmpPath, this.filePath);
  }

  async getItem(key: string): Promise<string | null> {
    return this.enqueue(async () => {
      const map = await this.ensureLoaded();
      return Object.prototype.hasOwnProperty.call(map, key) ? map[key] : null;
    });
  }

  async setItem(key: string, value: string): Promise<void> {
    return this.enqueue(async () => {
      const map = await this.ensureLoaded();
      map[key] = value;
      await this.flush();
    });
  }

  async removeItem(key: string): Promise<void> {
    return this.enqueue(async () => {
      const map = await this.ensureLoaded();
      delete map[key];
      await this.flush();
    });
  }

  async keys(): Promise<string[]> {
    return this.enqueue(async () => {
      const map = await this.ensureLoaded();
      return Object.keys(map);
    });
  }
}

export interface MinimalIDBFactory {
  open(name: string, version?: number): IDBOpenDBRequest;
}

/**
 * Browser IndexedDB StorageBackend using the standard Web IndexedDB API.
 */
export class IndexedDBStorageBackend implements StorageBackend {
  private dbName: string;
  private storeName: string;
  private factory: MinimalIDBFactory | undefined;
  private dbPromise: Promise<IDBDatabase> | null = null;

  constructor(
    dbName = 'playdatetech-vault',
    storeName = 'kv',
    idbFactory: MinimalIDBFactory | undefined = (globalThis as unknown as { indexedDB?: MinimalIDBFactory }).indexedDB
  ) {
    this.dbName = dbName;
    this.storeName = storeName;
    this.factory = idbFactory;
  }

  private openDb(): Promise<IDBDatabase> {
    if (this.dbPromise) return this.dbPromise;
    if (!this.factory) {
      return Promise.reject(new Error('IndexedDB is not available in this runtime'));
    }
    this.dbPromise = new Promise((resolve, reject) => {
      const req = this.factory!.open(this.dbName, 1);
      req.onupgradeneeded = () => {
        const db = req.result;
        if (!db.objectStoreNames.contains(this.storeName)) {
          db.createObjectStore(this.storeName);
        }
      };
      req.onsuccess = () => resolve(req.result);
      req.onerror = () => {
        this.dbPromise = null;
        reject(req.error ?? new Error('Failed to open IndexedDB'));
      };
    });
    return this.dbPromise;
  }

  async getItem(key: string): Promise<string | null> {
    const db = await this.openDb();
    return new Promise((resolve, reject) => {
      const tx = db.transaction(this.storeName, 'readonly');
      const req = tx.objectStore(this.storeName).get(key);
      req.onsuccess = () => resolve((req.result as string | undefined) ?? null);
      req.onerror = () => reject(req.error ?? new Error('IndexedDB get failed'));
    });
  }

  async setItem(key: string, value: string): Promise<void> {
    const db = await this.openDb();
    return new Promise((resolve, reject) => {
      const tx = db.transaction(this.storeName, 'readwrite');
      const req = tx.objectStore(this.storeName).put(value, key);
      const waitTx = 'oncomplete' in tx;
      if (waitTx) {
        tx.oncomplete = () => resolve();
        tx.onabort = () => reject(tx.error ?? new Error('IndexedDB put aborted'));
        tx.onerror = () => reject(tx.error ?? new Error('IndexedDB put failed'));
      } else {
        req.onsuccess = () => resolve();
      }
      req.onerror = () => reject(req.error ?? new Error('IndexedDB put failed'));
    });
  }

  async removeItem(key: string): Promise<void> {
    const db = await this.openDb();
    return new Promise((resolve, reject) => {
      const tx = db.transaction(this.storeName, 'readwrite');
      const req = tx.objectStore(this.storeName).delete(key);
      const waitTx = 'oncomplete' in tx;
      if (waitTx) {
        tx.oncomplete = () => resolve();
        tx.onabort = () => reject(tx.error ?? new Error('IndexedDB delete aborted'));
        tx.onerror = () => reject(tx.error ?? new Error('IndexedDB delete failed'));
      } else {
        req.onsuccess = () => resolve();
      }
      req.onerror = () => reject(req.error ?? new Error('IndexedDB delete failed'));
    });
  }

  async keys(): Promise<string[]> {
    const db = await this.openDb();
    return new Promise((resolve, reject) => {
      const tx = db.transaction(this.storeName, 'readonly');
      const req = tx.objectStore(this.storeName).getAllKeys();
      req.onsuccess = () => resolve((req.result as unknown[]).map((k) => String(k)));
      req.onerror = () => reject(req.error ?? new Error('IndexedDB keys failed'));
    });
  }
}
