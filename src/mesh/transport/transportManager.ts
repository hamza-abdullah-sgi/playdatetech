/**
 * PlayDateTech Full Mesh Layer 7 — Physical Transport Abstraction (/playdate/transport/1.0.0)
 *
 * Abstracts physical radios (WiFi Direct, Bluetooth 5, LoRa, WebRTC) behind a single
 * MeshTransport interface and selects the optimal transport per spec Section 7.3:
 * 1. WiFi Direct if recipient is reachable and message size > 10KB
 * 2. Bluetooth if recipient is reachable and message size <= 10KB (or WiFi Direct unavailable)
 * 3. WebRTC over internet if available and recipient not locally reachable
 * 4. LoRa if available and recipient not reachable over WiFi or Bluetooth
 * 5. Multi-hop mesh fallback if no direct transport can reach recipient
 */

export type TransportReceiveHandler = (data: Uint8Array, senderAddress: string) => void;

export interface MeshTransport {
  readonly name: 'wifi-direct' | 'bluetooth' | 'lora' | 'webrtc';
  readonly range: number; // meters
  readonly bandwidth: number; // bytes/sec
  available: boolean;
  send(data: Uint8Array, recipientAddress: string): Promise<void>;
  receive(handler: TransportReceiveHandler): Promise<void>;
  discover(): Promise<string[]>;
}

const WIFI_DIRECT_SIZE_THRESHOLD_BYTES = 10 * 1024; // 10 KB

export interface TransportSelectionResult {
  transport: MeshTransport['name'] | 'multi-hop';
  direct: boolean;
}

export class TransportManager {
  private transports = new Map<MeshTransport['name'], MeshTransport>();

  registerTransport(transport: MeshTransport): void {
    this.transports.set(transport.name, transport);
  }

  getTransport(name: MeshTransport['name']): MeshTransport | undefined {
    return this.transports.get(name);
  }

  /**
   * Select optimal transport for `recipientAddress` and `messageSizeBytes`.
   */
  async selectTransport(
    recipientAddress: string,
    messageSizeBytes: number
  ): Promise<TransportSelectionResult> {
    const wifi = this.transports.get('wifi-direct');
    const bt = this.transports.get('bluetooth');
    const webrtc = this.transports.get('webrtc');
    const lora = this.transports.get('lora');

    const wifiReachable =
      wifi?.available ? (await wifi.discover()).includes(recipientAddress) : false;
    const btReachable =
      bt?.available ? (await bt.discover()).includes(recipientAddress) : false;

    // 1. WiFi Direct if reachable and message > 10KB
    if (wifiReachable && messageSizeBytes > WIFI_DIRECT_SIZE_THRESHOLD_BYTES) {
      return { transport: 'wifi-direct', direct: true };
    }

    // 2. Bluetooth if reachable and message <= 10KB (or WiFi Direct unavailable)
    if (btReachable && (messageSizeBytes <= WIFI_DIRECT_SIZE_THRESHOLD_BYTES || !wifiReachable)) {
      return { transport: 'bluetooth', direct: true };
    }

    // If WiFi Direct is reachable even for small messages when BT isn't
    if (wifiReachable) {
      return { transport: 'wifi-direct', direct: true };
    }

    // 3. WebRTC over internet if available and recipient reachable
    if (webrtc?.available && (await webrtc.discover()).includes(recipientAddress)) {
      return { transport: 'webrtc', direct: true };
    }

    // 4. LoRa if available and recipient reachable
    if (lora?.available && (await lora.discover()).includes(recipientAddress)) {
      return { transport: 'lora', direct: true };
    }

    // 5. Fallback to multi-hop mesh routing
    return { transport: 'multi-hop', direct: false };
  }

  /**
   * Send bytes using the automatically selected optimal transport.
   */
  async send(
    data: Uint8Array,
    recipientAddress: string,
    multiHopFallback?: (data: Uint8Array, recipientAddress: string) => Promise<void>
  ): Promise<TransportSelectionResult> {
    const selection = await this.selectTransport(recipientAddress, data.length);
    if (selection.transport === 'multi-hop') {
      if (!multiHopFallback) {
        throw new Error(`No direct transport available for ${recipientAddress} and no multi-hop fallback provided`);
      }
      await multiHopFallback(data, recipientAddress);
      return selection;
    }

    const transport = this.transports.get(selection.transport);
    if (!transport) {
      throw new Error(`Selected transport ${selection.transport} is not registered`);
    }
    await transport.send(data, recipientAddress);
    return selection;
  }
}
