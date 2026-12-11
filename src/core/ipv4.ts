import { clampInteger, type Ipv4Octets } from './fields.ts';

export const IPV4_MIN_HEADER_BYTES = 20;
export const IPV4_MAX_HEADER_BYTES = 60;

/** Flags are laid out in the standard IPv4 bit order: Reserved (0x4), DF (0x2), MF (0x1). */
export interface Ipv4Flags {
  reserved: boolean;
  df: boolean;
  mf: boolean;
}

export interface Ipv4PduFields {
  ihl: number;
  tos: number;
  totalLength: number;
  identification: number;
  flags: Ipv4Flags;
  /** Fragment offset in bytes; must be a multiple of 8. */
  fragmentOffsetBytes: number;
  ttl: number;
  protocol: number;
  /** null/undefined means "compute automatically". */
  checksum?: number | null;
  source: readonly number[];
  destination: readonly number[];
  options?: Uint8Array;
  /** Raw bytes appended after the header. */
  payload?: Uint8Array;
}

export const DEFAULT_IPV4_FIELDS: Ipv4PduFields = {
  ihl: 5,
  tos: 0,
  totalLength: 20,
  identification: 0,
  flags: { reserved: false, df: false, mf: false },
  fragmentOffsetBytes: 0,
  ttl: 64,
  protocol: 6,
  checksum: null,
  source: [192, 168, 0, 1],
  destination: [192, 168, 0, 2],
  options: new Uint8Array(0),
  payload: new Uint8Array(0),
};

function normalizeOctets(values: readonly number[]): Ipv4Octets {
  return [
    clampInteger(values[0] ?? 0, 0, 255),
    clampInteger(values[1] ?? 0, 0, 255),
    clampInteger(values[2] ?? 0, 0, 255),
    clampInteger(values[3] ?? 0, 0, 255),
  ];
}

function normalizeOptions(options: Uint8Array | undefined, length: number): Uint8Array {
  const result = new Uint8Array(length);
  if (options !== undefined) {
    result.set(options.subarray(0, length));
  }
  return result;
}

/** One's complement of the one's complement sum of all 16-bit header words. */
export function computeIpv4HeaderChecksum(header: Uint8Array): number {
  let sum = 0;

  for (let index = 0; index + 1 < header.length; index += 2) {
    sum += ((header[index] ?? 0) << 8) | (header[index + 1] ?? 0);
  }
  if (header.length % 2 !== 0) {
    sum += (header[header.length - 1] ?? 0) << 8;
  }

  while (sum > 0xffff) {
    sum = (sum & 0xffff) + (sum >>> 16);
  }

  return ~sum & 0xffff;
}

/** A checksum computed over a packet that includes its checksum should be 0. */
export function verifyIpv4HeaderChecksum(bytes: Uint8Array): boolean {
  if (bytes.length < IPV4_MIN_HEADER_BYTES) {
    return false;
  }

  const ihl = (bytes[0] ?? 0) & 0x0f;
  if (ihl < 5) {
    return false;
  }

  const headerLength = ihl * 4;
  if (bytes.length < headerLength) {
    return false;
  }

  return computeIpv4HeaderChecksum(bytes.subarray(0, headerLength)) === 0;
}

export class Ipv4Pdu {
  ihl: number;
  tos: number;
  totalLength: number;
  identification: number;
  flags: Ipv4Flags;
  fragmentOffsetBytes: number;
  ttl: number;
  protocol: number;
  /** When null, toByteArray() computes and writes the checksum. */
  checksum: number | null;
  source: Ipv4Octets;
  destination: Ipv4Octets;
  options: Uint8Array;
  payload: Uint8Array;

  constructor(fields: Partial<Ipv4PduFields> = {}) {
    const defaults = DEFAULT_IPV4_FIELDS;

    this.ihl = clampInteger(fields.ihl ?? defaults.ihl, 5, 15);
    this.tos = clampInteger(fields.tos ?? defaults.tos, 0, 255);
    this.totalLength = clampInteger(fields.totalLength ?? defaults.totalLength, 0, 0xffff);
    this.identification = clampInteger(fields.identification ?? defaults.identification, 0, 0xffff);
    this.flags = {
      ...defaults.flags,
      ...(fields.flags ?? {}),
    };
    this.fragmentOffsetBytes = clampInteger(
      fields.fragmentOffsetBytes ?? defaults.fragmentOffsetBytes,
      0,
      0x1fff * 8,
    );
    this.ttl = clampInteger(fields.ttl ?? defaults.ttl, 0, 255);
    this.protocol = clampInteger(fields.protocol ?? defaults.protocol, 0, 255);
    this.checksum =
      fields.checksum === undefined || fields.checksum === null
        ? null
        : clampInteger(fields.checksum, 0, 0xffff);
    this.source = normalizeOctets(fields.source ?? defaults.source);
    this.destination = normalizeOctets(fields.destination ?? defaults.destination);
    this.options = normalizeOptions(fields.options, (this.ihl - 5) * 4);
    this.payload = new Uint8Array(fields.payload ?? []);
  }

  get headerLength(): number {
    return this.ihl * 4;
  }

  /** 13-bit fragment offset in 8-byte units. */
  get fragmentOffsetUnits(): number {
    return Math.min(0x1fff, Math.floor(this.fragmentOffsetBytes / 8));
  }

  private writeHeader(checksum: number): Uint8Array {
    const bytes = new Uint8Array(this.headerLength);
    const offset = this.fragmentOffsetUnits;
    const flags = (this.flags.reserved ? 0x4 : 0) | (this.flags.df ? 0x2 : 0) | (this.flags.mf ? 0x1 : 0);

    bytes[0] = 0x40 | this.ihl;
    bytes[1] = this.tos;
    bytes[2] = this.totalLength >>> 8;
    bytes[3] = this.totalLength & 0xff;
    bytes[4] = this.identification >>> 8;
    bytes[5] = this.identification & 0xff;
    bytes[6] = (flags << 5) | (offset >>> 8);
    bytes[7] = offset & 0xff;
    bytes[8] = this.ttl;
    bytes[9] = this.protocol;
    bytes[10] = checksum >>> 8;
    bytes[11] = checksum & 0xff;
    bytes.set(this.source, 12);
    bytes.set(this.destination, 16);
    bytes.set(this.options, IPV4_MIN_HEADER_BYTES);

    return bytes;
  }

  /** Checksum derived from the current header contents, ignoring any override. */
  computedChecksum(): number {
    return computeIpv4HeaderChecksum(this.writeHeader(0));
  }

  toByteArray(): Uint8Array {
    const header = this.writeHeader(this.checksum ?? this.computedChecksum());
    if (this.payload.length === 0) {
      return header;
    }

    const packet = new Uint8Array(header.length + this.payload.length);
    packet.set(header, 0);
    packet.set(this.payload, header.length);
    return packet;
  }

  verifyChecksum(): boolean {
    const header = this.toByteArray().subarray(0, this.headerLength);
    return computeIpv4HeaderChecksum(header) === 0;
  }

  static fromByteArray(bytes: Uint8Array): Ipv4Pdu {
    if (bytes.length < IPV4_MIN_HEADER_BYTES) {
      throw new Error(`An IPv4 header needs at least ${IPV4_MIN_HEADER_BYTES} bytes.`);
    }

    const firstByte = bytes[0] ?? 0;
    const version = firstByte >>> 4;
    const ihl = firstByte & 0x0f;

    if (version !== 4) {
      throw new Error(`Expected IPv4 version 4, got ${version}.`);
    }
    if (ihl < 5) {
      throw new Error(`Invalid IHL ${ihl}; an IPv4 header needs at least 5 words.`);
    }

    const headerLength = ihl * 4;
    if (bytes.length < headerLength) {
      throw new Error(`IHL ${ihl} requires ${headerLength} header bytes, got ${bytes.length}.`);
    }

    const flagsByte = bytes[6] ?? 0;
    const rawOffset = ((flagsByte & 0x1f) << 8) | (bytes[7] ?? 0);
    const checksum = ((bytes[10] ?? 0) << 8) | (bytes[11] ?? 0);

    return new Ipv4Pdu({
      ihl,
      tos: bytes[1] ?? 0,
      totalLength: ((bytes[2] ?? 0) << 8) | (bytes[3] ?? 0),
      identification: ((bytes[4] ?? 0) << 8) | (bytes[5] ?? 0),
      flags: {
        reserved: (flagsByte & 0x80) !== 0,
        df: (flagsByte & 0x40) !== 0,
        mf: (flagsByte & 0x20) !== 0,
      },
      fragmentOffsetBytes: rawOffset * 8,
      ttl: bytes[8] ?? 0,
      protocol: bytes[9] ?? 0,
      checksum,
      source: [bytes[12] ?? 0, bytes[13] ?? 0, bytes[14] ?? 0, bytes[15] ?? 0],
      destination: [bytes[16] ?? 0, bytes[17] ?? 0, bytes[18] ?? 0, bytes[19] ?? 0],
      options: bytes.slice(IPV4_MIN_HEADER_BYTES, headerLength),
      payload: bytes.slice(headerLength),
    });
  }
}
