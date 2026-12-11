/**
 * PlayDateTech Relay Contribution Layer — Entry Point
 *
 * Automatically chooses Relay Server Mode on capable devices or Client Mode
 * on battery/NAT-constrained devices.
 */

import type { PlayDateIdentity } from '../primitives/identity.js';
import { canRunRelayServer, type CapabilityEnvironment } from './capabilityDetection.js';
import {
  RelayServer,
  type RelayAnnouncement,
  type RelayDHTAdapter,
  type RelayServerLimits,
  type RelayServerOptions,
} from './relayServer.js';
import { RelayDiscovery, type RelayDiscoveryOptions } from './relayDiscovery.js';

export type RelayMode = 'server' | 'client';

export interface RelayContributionResult {
  mode: RelayMode;
  server?: RelayServer;
  connectedRelays: RelayAnnouncement[];
}

export interface RelayContributionOptions {
  multiaddr: string;
  dht: RelayDHTAdapter;
  capabilityEnv?: CapabilityEnvironment;
  limits?: Partial<RelayServerLimits>;
  serverOptions?: RelayServerOptions;
  discoveryOptions?: RelayDiscoveryOptions;
  connectToRelay?: (relay: RelayAnnouncement) => Promise<boolean>;
}

/**
 * Initialize the Relay Contribution Layer for a PlayDateTech node.
 */
export async function initRelayContribution(
  didOrIdentity: string | PlayDateIdentity,
  options: RelayContributionOptions
): Promise<RelayContributionResult> {
  const capable = await canRunRelayServer(options.capabilityEnv);

  if (capable) {
    const server = new RelayServer(
      didOrIdentity,
      options.multiaddr,
      options.dht,
      options.limits,
      options.serverOptions
    );
    await server.start();
    return {
      mode: 'server',
      server,
      connectedRelays: [],
    };
  }

  const discovery = new RelayDiscovery(options.dht, options.discoveryOptions);
  const relays = await discovery.discoverRelays();
  const connectedRelays: RelayAnnouncement[] = [];

  for (const relay of relays) {
    const ok = options.connectToRelay ? await options.connectToRelay(relay) : true;
    if (ok) {
      connectedRelays.push(relay);
    }
  }

  return {
    mode: 'client',
    connectedRelays,
  };
}
