/**
 * PlayDateTech — Live Node.js TCP Mesh Link Adapter (Zero External Dependencies)
 *
 * Provides a real over-the-wire `MeshLinkAdapter` using Node's built-in `node:net`
 * TCP sockets (dynamically imported so browser bundles remain clean) with:
 * - Mutual Ed25519 challenge-response handshake & handshake timeout
 * - Bounded connection limit & max line byte cap
 * - Synchronous line framing + per-socket serialized frame queue (no async buffer races)
 * - Safe duplicate-peer replacement & hop-by-hop reverse-routed discovery / ACKs
 */

import type * as NetTypes from 'node:net';
import nacl from 'tweetnacl';
import naclUtil from 'tweetnacl-util';
import { signObject, verifyObjectWithDID } from '../../primitives/encryption.js';
import { isValidDID, type PlayDateIdentity } from '../../primitives/identity.js';
import { MeshNode, type EpidemicCarryPacket, type MeshLinkAdapter } from '../meshNode.js';
import type {
  DeliveryConfirmation,
  MeshRoutingEnvelope,
  PathDiscoveryRequest,
  PathDiscoveryResponse,
} from '../types.js';

const { decodeBase64, encodeBase64 } = naclUtil;
const MAX_TCP_LINE_BYTES = 1024 * 1024; // 1 MiB frame safety limit
const HELLO_MAX_SKEW_MS = 300_000;
const DEFAULT_HANDSHAKE_TIMEOUT_MS = 5_000;
const DEFAULT_MAX_CONNECTIONS = 64;

type TcpFrame =
  | { type: 'challenge'; nonce: string }
  | { type: 'hello'; did: string; challenge: string; timestamp: string; signature: string }
  | { type: 'discover_req'; req: PathDiscoveryRequest }
  | { type: 'discover_res'; res: PathDiscoveryResponse }
  | { type: 'envelope'; env: Omit<MeshRoutingEnvelope, 'payload'> & { payloadBase64: string } }
  | { type: 'ack'; confirmation: DeliveryConfirmation }
  | { type: 'epidemic'; packet: EpidemicCarryPacket };

export class TcpMeshPeer {
  readonly identity: PlayDateIdentity;
  readonly node: MeshNode;
  private server: NetTypes.Server | null = null;
  private peers = new Map<string, { socket: NetTypes.Socket; latencyMs: number }>();
  private activeSockets = new Set<NetTypes.Socket>();
  private maxLineBytes: number;
  private handshakeTimeoutMs: number;
  private maxConnections: number;

  constructor(
    identity: PlayDateIdentity,
    options: {
      discoveryTimeoutMs?: number;
      maxLineBytes?: number;
      handshakeTimeoutMs?: number;
      maxConnections?: number;
    } = {}
  ) {
    this.identity = identity;
    this.maxLineBytes = options.maxLineBytes ?? MAX_TCP_LINE_BYTES;
    this.handshakeTimeoutMs = options.handshakeTimeoutMs ?? DEFAULT_HANDSHAKE_TIMEOUT_MS;
    this.maxConnections = options.maxConnections ?? DEFAULT_MAX_CONNECTIONS;
    const adapter: MeshLinkAdapter = {
      getNeighbors: () =>
        Array.from(this.peers.entries()).map(([did, info]) => ({ did, latencyMs: info.latencyMs })),
      sendDiscoveryRequest: async (neighborDID, req) => {
        this.sendFrame(neighborDID, { type: 'discover_req', req });
      },
      sendDiscoveryResponse: async (nextHopDID, res) => {
        this.sendFrame(nextHopDID, { type: 'discover_res', res });
      },
      sendEnvelope: async (nextHopDID, env) => {
        const { payload, ...rest } = env;
        this.sendFrame(nextHopDID, {
          type: 'envelope',
          env: { ...rest, payloadBase64: encodeBase64(payload) },
        });
      },
      sendAck: async (nextHopDID, confirmation) => {
        if (this.peers.has(nextHopDID)) {
          this.sendFrame(nextHopDID, { type: 'ack', confirmation });
        }
      },
      sendEpidemic: async (neighborDID, packet) => {
        this.sendFrame(neighborDID, { type: 'epidemic', packet });
      },
    };
    this.node = new MeshNode(identity, adapter, {
      discoveryTimeoutMs: options.discoveryTimeoutMs ?? 40,
    });
  }

  private sendFrame(targetDID: string, frame: TcpFrame): void {
    const peer = this.peers.get(targetDID);
    if (!peer) throw new Error(`TCP peer ${targetDID} not connected`);
    peer.socket.write(`${JSON.stringify(frame)}\n`);
  }

  private attachSocket(socket: NetTypes.Socket, expectedRemoteDID?: string, latencyMs = 5): Promise<string> {
    if (this.activeSockets.size >= this.maxConnections) {
      socket.destroy();
      return Promise.reject(new Error(`Max TCP connections (${this.maxConnections}) exceeded`));
    }
    this.activeSockets.add(socket);

    return new Promise((resolve, reject) => {
      let buffer = '';
      let remoteDID = expectedRemoteDID ?? '';
      let authenticated = false;
      let resolved = false;
      let closed = false;
      let frameQueue: Promise<void> = Promise.resolve();
      const localChallenge = encodeBase64(nacl.randomBytes(32));

      const handshakeTimer = setTimeout(() => {
        if (!authenticated) {
          failAndClose(new Error('TCP handshake timed out'));
        }
      }, this.handshakeTimeoutMs);
      handshakeTimer.unref?.();

      const clearTimer = () => clearTimeout(handshakeTimer);

      const failAndClose = (err: Error) => {
        closed = true;
        clearTimer();
        if (!resolved) {
          resolved = true;
          reject(err);
        }
        socket.destroy();
      };

      const processLine = async (line: string): Promise<void> => {
        if (closed) return;

        let frame: TcpFrame;
        try {
          frame = JSON.parse(line) as TcpFrame;
        } catch {
          failAndClose(new Error('Malformed JSON TCP frame'));
          return;
        }

        try {
          if (frame.type === 'challenge') {
            if (typeof frame.nonce !== 'string' || frame.nonce.length === 0) {
              failAndClose(new Error('Invalid TCP challenge nonce'));
              return;
            }
            const helloCore = {
              did: this.identity.did,
              challenge: frame.nonce,
              timestamp: new Date().toISOString(),
            };
            const signedHello: TcpFrame = {
              type: 'hello',
              ...helloCore,
              signature: signObject(helloCore, this.identity.edSecretKey),
            };
            socket.write(`${JSON.stringify(signedHello)}\n`);
            return;
          }

          if (frame.type === 'hello') {
            const ts = new Date(frame.timestamp).getTime();
            const now = Date.now();
            const core = {
              did: frame.did,
              challenge: frame.challenge,
              timestamp: frame.timestamp,
            };
            const valid =
              isValidDID(frame.did) &&
              frame.did !== this.identity.did &&
              frame.challenge === localChallenge &&
              !Number.isNaN(ts) &&
              Math.abs(now - ts) <= HELLO_MAX_SKEW_MS &&
              (!expectedRemoteDID || frame.did === expectedRemoteDID) &&
              verifyObjectWithDID(core, frame.signature, frame.did);

            if (!valid) {
              failAndClose(new Error('TCP hello signature or challenge verification failed'));
              return;
            }

            remoteDID = frame.did;
            authenticated = true;
            clearTimer();

            const existing = this.peers.get(remoteDID);
            if (existing && existing.socket !== socket) {
              existing.socket.destroy();
            }
            this.peers.set(remoteDID, { socket, latencyMs });

            if (!resolved) {
              resolved = true;
              resolve(remoteDID);
            }
            return;
          }

          if (!authenticated) {
            failAndClose(new Error(`Unauthenticated TCP frame '${frame.type}' rejected`));
            return;
          }

          if (frame.type === 'discover_req') {
            await this.node.receiveDiscoveryRequest(frame.req);
          } else if (frame.type === 'discover_res') {
            this.node.receiveDiscoveryResponse(frame.res);
          } else if (frame.type === 'envelope') {
            const { payloadBase64, ...rest } = frame.env;
            await this.node.receiveEnvelope({ ...rest, payload: decodeBase64(payloadBase64) });
          } else if (frame.type === 'ack') {
            this.node.receiveAck(frame.confirmation);
          } else if (frame.type === 'epidemic') {
            await this.node.receiveEpidemic(frame.packet);
          }
        } catch (err) {
          failAndClose(err instanceof Error ? err : new Error(String(err)));
        }
      };

      socket.write(`${JSON.stringify({ type: 'challenge', nonce: localChallenge } satisfies TcpFrame)}\n`);

      // Parse newline-delimited frames synchronously; execute handlers strictly sequentially in frameQueue
      socket.on('data', (chunk: Buffer) => {
        if (closed) return;
        buffer += chunk.toString('utf8');
        if (Buffer.byteLength(buffer, 'utf8') > this.maxLineBytes) {
          buffer = '';
          failAndClose(new Error(`TCP frame exceeded max size (${this.maxLineBytes} bytes)`));
          return;
        }

        const lines: string[] = [];
        let idx: number;
        while ((idx = buffer.indexOf('\n')) !== -1) {
          const line = buffer.slice(0, idx).trim();
          buffer = buffer.slice(idx + 1);
          if (line) lines.push(line);
        }

        for (const line of lines) {
          frameQueue = frameQueue.then(() => processLine(line));
        }
      });

      socket.on('close', () => {
        closed = true;
        clearTimer();
        this.activeSockets.delete(socket);
        if (remoteDID && authenticated && this.peers.get(remoteDID)?.socket === socket) {
          this.peers.delete(remoteDID);
        }
      });
      socket.on('error', (err) => {
        clearTimer();
        if (!resolved) {
          resolved = true;
          reject(err);
        }
      });
    });
  }

  async listen(port = 0, host = '127.0.0.1'): Promise<{ host: string; port: number }> {
    const net = await import('node:net');
    this.server = net.createServer((socket) => {
      this.attachSocket(socket).catch(() => {});
    });
    return new Promise((resolve, reject) => {
      this.server!.once('error', reject);
      this.server!.listen(port, host, () => {
        const addr = this.server!.address() as NetTypes.AddressInfo;
        resolve({ host: addr.address, port: addr.port });
      });
    });
  }

  async connect(host: string, port: number, latencyMs = 5, expectedRemoteDID?: string): Promise<string> {
    const net = await import('node:net');
    return new Promise((resolve, reject) => {
      const socket = net.createConnection({ host, port }, () => {
        this.attachSocket(socket, expectedRemoteDID, latencyMs).then(resolve, reject);
      });
      socket.once('error', reject);
    });
  }

  async close(): Promise<void> {
    for (const socket of this.activeSockets) {
      socket.destroy();
    }
    this.activeSockets.clear();
    this.peers.clear();
    if (this.server) {
      await new Promise<void>((resolve) => this.server!.close(() => resolve()));
      this.server = null;
    }
  }
}
