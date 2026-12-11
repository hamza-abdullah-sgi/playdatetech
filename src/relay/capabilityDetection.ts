/**
 * PlayDateTech Relay Contribution Layer — Capability Detection
 *
 * Determines whether the current device can act as a Circuit Relay v2 server:
 * 1. Not running on battery (Battery Status API: charging !== false)
 * 2. Publicly reachable IP (via pluggable STUN / reachability probe)
 * 3. User has not opted out (`relay_opt_out !== "true"`)
 */

import { isPrivateOrLoopbackHost } from '../mesh/gateway/fetchForwarder.js';

export interface BatteryManagerLike {
  charging: boolean;
  level?: number;
}

export interface CapabilityEnvironment {
  getBattery?: () => Promise<BatteryManagerLike>;
  checkPublicReachability?: () => Promise<boolean>;
  getStorageItem?: (key: string) => string | null;
  iceServers?: Array<{ urls: string | string[] }>;
}

const DEFAULT_OPT_OUT_KEY = 'relay_opt_out';

/**
 * Default browser heuristic public reachability check.
 * Production relays behind NAT/CGNAT should inject an inbound dial-back / AutoNAT
 * `checkPublicReachability` probe since STUN `srflx` alone does not guarantee inbound reachability.
 */
export async function defaultCheckPublicReachability(
  options: { iceServers?: Array<{ urls: string | string[] }>; timeoutMs?: number } = {}
): Promise<boolean> {
  if (typeof globalThis === 'undefined') return false;
  const rtc = (globalThis as any).RTCPeerConnection;
  if (typeof rtc !== 'function') return false;

  return new Promise<boolean>((resolve) => {
    let resolved = false;
    let timer: ReturnType<typeof setTimeout> | undefined;
    const done = (val: boolean) => {
      if (!resolved) {
        resolved = true;
        if (timer !== undefined) clearTimeout(timer);
        resolve(val);
      }
    };

    try {
      const pc = new rtc({
        iceServers: options.iceServers ?? [{ urls: 'stun:stun.l.google.com:19302' }],
      });
      pc.createDataChannel('probe');
      pc.onicecandidate = (evt: any) => {
        const candidate: string | undefined = evt?.candidate?.candidate;
        if (!candidate) return;
        const parts = candidate.split(' ');
        const ip = parts[4];
        const isPublicType = candidate.includes('typ host') || candidate.includes('typ srflx');
        if (isPublicType && ip && !isPrivateOrLoopbackHost(ip)) {
          pc.close();
          done(true);
        }
      };
      pc.createOffer()
        .then((offer: any) => pc.setLocalDescription(offer))
        .catch(() => done(false));
      timer = setTimeout(() => {
        try {
          pc.close();
        } catch {
          // ignore
        }
        done(false);
      }, options.timeoutMs ?? 2500);
    } catch {
      done(false);
    }
  });
}

/**
 * Detect whether the current device is capable of running a relay server.
 */
export async function canRunRelayServer(env: CapabilityEnvironment = {}): Promise<boolean> {
  // Check 1: Battery Status API
  const getBattery =
    env.getBattery ??
    (typeof navigator !== 'undefined' && typeof (navigator as any).getBattery === 'function'
      ? () => (navigator as any).getBattery()
      : undefined);

  if (getBattery) {
    try {
      const battery = await getBattery();
      if (battery && battery.charging === false) {
        return false;
      }
    } catch {
      // If Battery API throws, do not block desktop/server environments
    }
  }

  // Check 2: User opt-out
  const getStorageItem =
    env.getStorageItem ??
    (typeof localStorage !== 'undefined' ? (k: string) => localStorage.getItem(k) : undefined);

  if (getStorageItem && getStorageItem(DEFAULT_OPT_OUT_KEY) === 'true') {
    return false;
  }

  // Check 3: Public IP reachability
  const checkReachable =
    env.checkPublicReachability ?? (() => defaultCheckPublicReachability({ iceServers: env.iceServers }));
  const reachable = await checkReachable();
  if (!reachable) {
    return false;
  }

  return true;
}
