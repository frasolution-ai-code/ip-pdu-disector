import { clampInteger, normalizeIpv6Hextets, type Ipv6Hextets } from './fields.ts';
import {
  applyIpv6NextHeaderChain,
  type EncodedIpv6Extension,
} from './ipv6Extensions.ts';

export const IPV6_HEADER_BYTES = 40;

export interface Ipv6PduFields {
  trafficClass: number;
  flowLabel: number;
  payloadLength: number;
  /** Final upper-layer next header when extension headers are present. */
  nextHeader: number;
  hopLimit: number;
  source: readonly number[];
  destination: readonly number[];
  /** Optional extension-header chain, in the order they appear on the wire. */
  extensions?: readonly EncodedIpv6Extension[];
  /** Optional bytes after the extension chain. */
  payload?: Uint8Array;
}

export const DEFAULT_IPV6_FIELDS: Ipv6PduFields = {
  trafficClass: 0,
  flowLabel: 0,
  payloadLength: 0,
  nextHeader: 6,
  hopLimit: 64,
  source: [0x2001, 0x0db8, 0, 0, 0, 0, 0, 1],
  destination: [0x2001, 0x0db8, 0, 0, 0, 0, 0, 2],
  extensions: [],
  payload: new Uint8Array(0),
};

function writeAddress(bytes: Uint8Array, offset: number, hextets: Ipv6Hextets): void {
  for (let index = 0; index < 8; index += 1) {
    const value = hextets[index] ?? 0;
    bytes[offset + index * 2] = value >>> 8;
    bytes[offset + index * 2 + 1] = value & 0xff;
  }
}

function readAddress(bytes: Uint8Array, offset: number): Ipv6Hextets {
  const values: number[] = [];
  for (let index = 0; index < 8; index += 1) {
    values.push(((bytes[offset + index * 2] ?? 0) << 8) | (bytes[offset + index * 2 + 1] ?? 0));
  }

  const [a, b, c, d, e, f, g, h] = values;
  return [
    a ?? 0,
    b ?? 0,
    c ?? 0,
    d ?? 0,
    e ?? 0,
    f ?? 0,
    g ?? 0,
    h ?? 0,
  ];
}

export class Ipv6Pdu {
  trafficClass: number;
  flowLabel: number;
  payloadLength: number;
  nextHeader: number;
  hopLimit: number;
  source: Ipv6Hextets;
  destination: Ipv6Hextets;
  extensions: EncodedIpv6Extension[];
  payload: Uint8Array;

  constructor(fields: Partial<Ipv6PduFields> = {}) {
    const defaults = DEFAULT_IPV6_FIELDS;

    this.trafficClass = clampInteger(fields.trafficClass ?? defaults.trafficClass, 0, 255);
    this.flowLabel = clampInteger(fields.flowLabel ?? defaults.flowLabel, 0, 0xfffff);
    this.payloadLength = clampInteger(fields.payloadLength ?? defaults.payloadLength, 0, 0xffff);
    this.nextHeader = clampInteger(fields.nextHeader ?? defaults.nextHeader, 0, 255);
    this.hopLimit = clampInteger(fields.hopLimit ?? defaults.hopLimit, 0, 255);
    this.source = normalizeIpv6Hextets(fields.source ?? defaults.source);
    this.destination = normalizeIpv6Hextets(fields.destination ?? defaults.destination);
    this.extensions = (fields.extensions ?? defaults.extensions ?? []).map((extension) => ({
      type: clampInteger(extension.type, 0, 255),
      bytes: new Uint8Array(extension.bytes),
    }));
    this.payload = new Uint8Array(fields.payload ?? defaults.payload ?? []);
  }

  get extensionLength(): number {
    return this.extensions.reduce((sum, extension) => sum + extension.bytes.length, 0);
  }

  /** Extension bytes plus upper-layer payload bytes. */
  get computedPayloadLength(): number {
    return this.extensionLength + this.payload.length;
  }

  toByteArray(): Uint8Array {
    const chain = applyIpv6NextHeaderChain(this.extensions, this.nextHeader);
    const extensionLength = chain.reduce((sum, extension) => sum + extension.bytes.length, 0);
    const bytes = new Uint8Array(IPV6_HEADER_BYTES + extensionLength + this.payload.length);

    bytes[0] = 0x60 | ((this.trafficClass >>> 4) & 0x0f);
    bytes[1] = ((this.trafficClass & 0x0f) << 4) | ((this.flowLabel >>> 16) & 0x0f);
    bytes[2] = (this.flowLabel >>> 8) & 0xff;
    bytes[3] = this.flowLabel & 0xff;
    bytes[4] = this.payloadLength >>> 8;
    bytes[5] = this.payloadLength & 0xff;
    bytes[6] = chain[0]?.type ?? this.nextHeader;
    bytes[7] = this.hopLimit;
    writeAddress(bytes, 8, this.source);
    writeAddress(bytes, 24, this.destination);

    let offset = IPV6_HEADER_BYTES;
    for (const extension of chain) {
      bytes.set(extension.bytes, offset);
      offset += extension.bytes.length;
    }
    bytes.set(this.payload, offset);

    return bytes;
  }

  static fromByteArray(bytes: Uint8Array): Ipv6Pdu {
    if (bytes.length < IPV6_HEADER_BYTES) {
      throw new Error(`An IPv6 base header needs ${IPV6_HEADER_BYTES} bytes.`);
    }

    const firstByte = bytes[0] ?? 0;
    const version = firstByte >>> 4;
    if (version !== 6) {
      throw new Error(`Expected IPv6 version 6, got ${version}.`);
    }

    return new Ipv6Pdu({
      trafficClass: ((firstByte & 0x0f) << 4) | ((bytes[1] ?? 0) >>> 4),
      flowLabel: (((bytes[1] ?? 0) & 0x0f) << 16) | ((bytes[2] ?? 0) << 8) | (bytes[3] ?? 0),
      payloadLength: ((bytes[4] ?? 0) << 8) | (bytes[5] ?? 0),
      nextHeader: bytes[6] ?? 0,
      hopLimit: bytes[7] ?? 0,
      source: readAddress(bytes, 8),
      destination: readAddress(bytes, 24),
      // Keep all trailing bytes. This preserves a packet exactly even when the
      // caller does not ask us to parse its extension chain.
      payload: bytes.slice(IPV6_HEADER_BYTES),
    });
  }
}
