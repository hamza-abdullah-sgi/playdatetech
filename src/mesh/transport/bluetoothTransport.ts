/**
 * PlayDateTech Full Mesh Layer 7 — Bluetooth 5 Transport Adapter (~100m, ~2 Mbps)
 */

import { BaseRadioTransport } from './baseRadioTransport.js';

export class BluetoothTransport extends BaseRadioTransport {
  readonly name = 'bluetooth' as const;
  readonly range = 100; // meters
  readonly bandwidth = 250_000; // ~2 Mbps in bytes/sec
}
