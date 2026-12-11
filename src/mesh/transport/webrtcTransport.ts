/**
 * PlayDateTech Full Mesh Layer 7 — WebRTC (Internet) Transport Adapter
 */

import { BaseRadioTransport } from './baseRadioTransport.js';

export class WebRTCTransport extends BaseRadioTransport {
  readonly name = 'webrtc' as const;
  readonly range = Number.POSITIVE_INFINITY; // global over internet
  readonly bandwidth = 10_000_000; // variable
}
