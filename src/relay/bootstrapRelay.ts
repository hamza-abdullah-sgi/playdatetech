/**
 * PlayDateTech — Cold-Start Bootstrap Relay Manager
 *
 * Manages temporary bootstrap relay connections (VITE_P2P_CIRCUIT_RELAYS)
 * with failover across multiple multiaddrs until the user-contributed relay
 * network is self-sustaining.
 */

export interface BootstrapRelayOptions {
  relays: string[];
  dial: (multiaddr: string) => Promise<void>;
  ping?: (multiaddr: string) => Promise<number>;
}

export class BootstrapRelayManager {
  private relays: string[];
  private dial: (multiaddr: string) => Promise<void>;
  private ping: (multiaddr: string) => Promise<number>;
  private connectedRelay: string | null = null;

  constructor(options: BootstrapRelayOptions) {
    this.relays = options.relays.map((r) => r.trim()).filter(Boolean);
    this.dial = options.dial;
    this.ping = options.ping ?? (async () => 15);
  }

  static parseRelayEnv(envValue: string): string[] {
    return envValue
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean);
  }

  async connect(): Promise<{ connected: boolean; relay?: string }> {
    for (const relay of this.relays) {
      try {
        await this.dial(relay);
        this.connectedRelay = relay;
        return { connected: true, relay };
      } catch {
        // try next configured bootstrap relay
      }
    }
    this.connectedRelay = null;
    return { connected: false };
  }

  async selectLowestLatencyRelay(): Promise<string | null> {
    let bestRelay: string | null = null;
    let bestLatency = Infinity;
    for (const relay of this.relays) {
      try {
        const latency = await this.ping(relay);
        if (latency < bestLatency) {
          bestLatency = latency;
          bestRelay = relay;
        }
      } catch {
        // unreachable relay
      }
    }
    return bestRelay;
  }

  getConnectedRelay(): string | null {
    return this.connectedRelay;
  }

  disconnect(): void {
    this.connectedRelay = null;
  }
}
