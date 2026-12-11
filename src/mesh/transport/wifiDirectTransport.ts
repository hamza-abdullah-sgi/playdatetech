/**
 * PlayDateTech Full Mesh Layer 7 — WiFi Direct Transport Adapter (~200m, ~250 Mbps)
 */

import { BaseRadioTransport, type RadioDriver } from './baseRadioTransport.js';

export type { RadioDriver };

export class WiFiDirectTransport extends BaseRadioTransport {
  readonly name = 'wifi-direct' as const;
  readonly range = 200; // meters
  readonly bandwidth = 31_250_000; // ~250 Mbps in bytes/sec
}
