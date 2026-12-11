/**
 * Shared Base Class for Layer 7 Physical Radio Transport Adapters
 */

import type { MeshTransport, TransportReceiveHandler } from './transportManager.js';

export interface RadioDriver {
  isAvailable(): boolean;
  send(data: Uint8Array, recipientAddress: string): Promise<void>;
  onReceive(handler: TransportReceiveHandler): void;
  discover(): Promise<string[]>;
}

export abstract class BaseRadioTransport implements MeshTransport {
  abstract readonly name: MeshTransport['name'];
  abstract readonly range: number;
  abstract readonly bandwidth: number;
  protected driver?: RadioDriver;

  constructor(driver?: RadioDriver) {
    this.driver = driver;
  }

  get available(): boolean {
    return this.driver ? this.driver.isAvailable() : false;
  }

  async send(data: Uint8Array, recipientAddress: string): Promise<void> {
    if (!this.driver || !this.available) {
      throw new Error(`${this.name} transport unavailable`);
    }
    await this.driver.send(data, recipientAddress);
  }

  async receive(handler: TransportReceiveHandler): Promise<void> {
    this.driver?.onReceive(handler);
  }

  async discover(): Promise<string[]> {
    return this.driver && this.available ? this.driver.discover() : [];
  }
}
