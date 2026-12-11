/**
 * PlayDateTech — Protocol Capability & Version Negotiation (/playdate/caps/1.0.0)
 *
 * Signed handshake allowing PlayDateTech nodes across minor versions (e.g. v1.1 vs v1.2)
 * to agree cleanly on supported features, cipher modes, padding, and max frame size.
 */

import { signObject, verifyObjectWithDID } from '../primitives/encryption.js';
import type { PlayDateIdentity } from '../primitives/identity.js';

export const CAPS_PROTOCOL_ID = '/playdate/caps/1.0.0';

export interface CapabilityAdvertisement {
  did: string;
  protocolVersion: string;
  supportedFeatures: string[];
  maxFrameBytes: number;
  supportsPadding: boolean;
  supportsRatchet: boolean;
  timestamp: string;
  signature: string;
}

export interface NegotiatedSessionParams {
  agreedVersion: string;
  commonFeatures: string[];
  maxFrameBytes: number;
  usePadding: boolean;
  useRatchet: boolean;
}

export function createCapabilityAd(
  identity: PlayDateIdentity,
  options: {
    protocolVersion?: string;
    supportedFeatures?: string[];
    maxFrameBytes?: number;
    supportsPadding?: boolean;
    supportsRatchet?: boolean;
  } = {}
): CapabilityAdvertisement {
  const unsigned = {
    did: identity.did,
    protocolVersion: options.protocolVersion ?? '1.2.1',
    supportedFeatures: options.supportedFeatures ?? [
      'onion-mesh',
      'chunking-v1',
      'acks-v1',
      'ratchet-v1',
      'ratchet-v2',
      'pubsub-v1',
    ],
    maxFrameBytes: options.maxFrameBytes ?? 65_536,
    supportsPadding: options.supportsPadding ?? true,
    supportsRatchet: options.supportsRatchet ?? true,
    timestamp: new Date().toISOString(),
  };
  return {
    ...unsigned,
    signature: signObject(unsigned, identity.edSecretKey),
  };
}

function compareSemver(a: string, b: string): number {
  const pa = a.split('.').map((n) => Number.parseInt(n, 10) || 0);
  const pb = b.split('.').map((n) => Number.parseInt(n, 10) || 0);
  const len = Math.max(pa.length, pb.length);
  for (let i = 0; i < len; i++) {
    const diff = (pa[i] ?? 0) - (pb[i] ?? 0);
    if (diff !== 0) return diff;
  }
  return 0;
}

export function verifyCapabilityAd(ad: CapabilityAdvertisement): boolean {
  if (
    !ad ||
    !ad.did ||
    !Number.isFinite(ad.maxFrameBytes) ||
    ad.maxFrameBytes <= 0 ||
    Number.isNaN(new Date(ad.timestamp).getTime())
  ) {
    return false;
  }
  const { signature, ...unsigned } = ad;
  return verifyObjectWithDID(unsigned, signature, ad.did);
}

/**
 * Negotiate mutually supported parameters from two verified CapabilityAdvertisements.
 */
export function negotiateCapabilities(
  local: CapabilityAdvertisement,
  remote: CapabilityAdvertisement
): NegotiatedSessionParams | null {
  if (!verifyCapabilityAd(local) || !verifyCapabilityAd(remote)) {
    return null;
  }
  const remoteSet = new Set(remote.supportedFeatures);
  const commonFeatures = local.supportedFeatures.filter((f) => remoteSet.has(f));
  const agreedVersion =
    compareSemver(local.protocolVersion, remote.protocolVersion) <= 0
      ? local.protocolVersion
      : remote.protocolVersion;

  return {
    agreedVersion, // lowest common semantic version
    commonFeatures,
    maxFrameBytes: Math.min(local.maxFrameBytes, remote.maxFrameBytes),
    usePadding: local.supportsPadding && remote.supportsPadding,
    useRatchet: local.supportsRatchet && remote.supportsRatchet,
  };
}
