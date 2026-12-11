/**
 * PlayDateTech Full Mesh Layer 7 — Pure-Software BroadcastChannel Mesh Transport
 *
 * Implements `MeshTransport` without radio hardware using standard browser
 * `BroadcastChannel` (multi-tab / worker local mesh) or an in-process
 * `MemoryBroadcastBus` when `BroadcastChannel` is unavailable (Node/server).
 */

import naclUtil from 'tweetnacl-util';
const { decodeBase64, encodeBase64 } = naclUtil;
import type { MeshTransport, TransportReceiveHandler } from './transportManager.js';

interface WireFrame {
  kind: 'hello' | 'data' | 'bye';
  from: string;
  to?: string;
  dataBase64?: string;
}

export class MemoryBroadcastBus {
  private channels = new Map<string, Set<(msg: WireFrame) => void>>();

  subscribe(channelName: string, listener: (msg: WireFrame) => void): () => void {
    const set = this.channels.get(channelName) ?? new Set();
    set.add(listener);
    this.channels.set(channelName, set);
    return () => {
      set.delete(listener);
    };
  }

  post(channelName: string, msg: WireFrame): void {
    const set = this.channels.get(channelName);
    if (!set) return;
    for (const listener of set) {
      listener(msg);
    }
  }
}

export class BroadcastChannelTransport implements MeshTransport {
  readonly name: MeshTransport['name'];
  readonly range = 50;
  readonly bandwidth = 50_000_000;
  available = true;

  readonly localAddress: string;
  private channelName: string;
  private bus?: MemoryBroadcastBus;
  private nativeChannel?: BroadcastChannel;
  private unsubscribe?: () => void;
  private peers = new Set<string>();
  private handlers: TransportReceiveHandler[] = [];

  constructor(
    localAddress: string,
    options: {
      channelName?: string;
      bus?: MemoryBroadcastBus;
      useNativeBroadcastChannel?: boolean;
      transportName?: MeshTransport['name'];
    } = {}
  ) {
    this.name = options.transportName ?? 'wifi-direct';
    this.localAddress = localAddress;
    this.channelName = options.channelName ?? 'playdate-mesh-local';
    this.bus = options.bus;

    const useNative =
      options.useNativeBroadcastChannel !== false &&
      !this.bus &&
      typeof globalThis.BroadcastChannel === 'function';

    if (useNative) {
      this.nativeChannel = new globalThis.BroadcastChannel(this.channelName);
      this.nativeChannel.onmessage = (ev: MessageEvent<WireFrame>) => {
        this.handleFrame(ev.data);
      };
    } else if (this.bus) {
      this.unsubscribe = this.bus.subscribe(this.channelName, (frame) => this.handleFrame(frame));
    }

    this.announcePresence();
  }

  announcePresence(): void {
    this.postFrame({ kind: 'hello', from: this.localAddress });
  }

  private postFrame(frame: WireFrame): void {
    if (!this.available) return;
    if (this.nativeChannel) {
      this.nativeChannel.postMessage(frame);
    } else if (this.bus) {
      this.bus.post(this.channelName, frame);
    }
  }

  private handleFrame(frame: WireFrame): void {
    if (!this.available || !frame || frame.from === this.localAddress) return;
    if (frame.kind === 'bye') {
      this.peers.delete(frame.from);
      return;
    }
    this.peers.add(frame.from);
    if (frame.kind === 'data' && (!frame.to || frame.to === this.localAddress) && frame.dataBase64) {
      let bytes: Uint8Array;
      try {
        bytes = decodeBase64(frame.dataBase64);
      } catch {
        return;
      }
      for (const h of this.handlers) {
        h(bytes, frame.from);
      }
    }
  }

  async send(data: Uint8Array, recipientAddress: string): Promise<void> {
    if (!this.available) {
      throw new Error('BroadcastChannelTransport is unavailable');
    }
    this.postFrame({
      kind: 'data',
      from: this.localAddress,
      to: recipientAddress,
      dataBase64: encodeBase64(data),
    });
  }

  async receive(handler: TransportReceiveHandler): Promise<void> {
    this.handlers.push(handler);
  }

  async discover(): Promise<string[]> {
    if (!this.available) return [];
    this.announcePresence();
    return Array.from(this.peers);
  }

  close(): void {
    if (this.available) {
      this.postFrame({ kind: 'bye', from: this.localAddress });
    }
    this.available = false;
    this.nativeChannel?.close();
    this.unsubscribe?.();
    this.peers.clear();
  }
}
