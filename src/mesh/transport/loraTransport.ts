/**
 * PlayDateTech Full Mesh Layer 7 — LoRa Transport Adapter (~15km, ~50 Kbps)
 */

import { BaseRadioTransport } from './baseRadioTransport.js';

export class LoRaTransport extends BaseRadioTransport {
  readonly name = 'lora' as const;
  readonly range = 15_000; // meters
  readonly bandwidth = 6_250; // ~50 Kbps in bytes/sec
}
