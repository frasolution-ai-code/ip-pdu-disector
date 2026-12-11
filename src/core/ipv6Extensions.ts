/**
 * IPv6 extension-header encoding helpers.
 *
 * Extension headers are stored as complete byte arrays, including their leading
 * Next Header field. The builder creates them with Next Header = 0 and then
 * `applyIpv6NextHeaderChain` fills in the real next-header value for the chain.
 */

export type Ipv6ExtensionKind =
  | 'hopByHop'
  | 'routing'
  | 'fragment'
  | 'ah'
  | 'destination'
  | 'mobility'
  | 'hip'
  | 'shim6'
  | 'custom';

export interface EncodedIpv6Extension {
  /** IANA Next Header value for this extension. */
  type: number;
  /** Complete extension header bytes, including the leading Next Header field. */
  bytes: Uint8Array;
}

export interface Ipv6ExtensionKindOption {
  value: Ipv6ExtensionKind;
  label: string;
  /** Fixed IANA type, or null when the user supplies the type. */
  type: number | null;
}

export const IPV6_EXTENSION_KINDS: readonly Ipv6ExtensionKindOption[] = [
  { value: 'hopByHop', label: '0 - Hop-by-Hop Options', type: 0 },
  { value: 'routing', label: '43 - Routing', type: 43 },
  { value: 'fragment', label: '44 - Fragment', type: 44 },
  { value: 'ah', label: '51 - Authentication Header (AH)', type: 51 },
  { value: 'destination', label: '60 - Destination Options', type: 60 },
  { value: 'mobility', label: '135 - Mobility', type: 135 },
  { value: 'hip', label: '139 - Host Identity Protocol (HIP)', type: 139 },
  { value: 'shim6', label: '140 - Shim6', type: 140 },
  { value: 'custom', label: 'Custom / experimental (raw)', type: null },
];

/**
 * Practical UI limits. IPv6 itself does not define a maximum number of
 * extension headers, but real packets use only a handful. The builder keeps
 * experimentation possible while warning about unusually long chains.
 */
export const IPV6_EXTENSION_MAX_HEADERS = 16;
export const IPV6_EXTENSION_LONG_CHAIN_THRESHOLD = 8;

export type Ipv6ExtensionChainIssueSeverity = 'warning' | 'error';

export interface Ipv6ExtensionChainIssue {
  severity: Ipv6ExtensionChainIssueSeverity;
  message: string;
}

export function fixedExtensionType(kind: Ipv6ExtensionKind): number | null {
  return IPV6_EXTENSION_KINDS.find((option) => option.value === kind)?.type ?? null;
}

function clampByte(value: number): number {
  if (!Number.isFinite(value)) {
    return 0;
  }
  return Math.min(0xff, Math.max(0, Math.trunc(value)));
}

function clampUint32(value: number): number {
  if (!Number.isFinite(value)) {
    return 0;
  }
  return Math.min(0xffffffff, Math.max(0, Math.trunc(value)));
}

function writeUint32(bytes: Uint8Array, offset: number, value: number): void {
  const safe = clampUint32(value);
  bytes[offset] = (safe >>> 24) & 0xff;
  bytes[offset + 1] = (safe >>> 16) & 0xff;
  bytes[offset + 2] = (safe >>> 8) & 0xff;
  bytes[offset + 3] = safe & 0xff;
}

/**
 * Generic extension headers use a length field in 8-octet units, excluding the
 * first 8 octets. The body therefore needs to be 6 + 8n bytes so that the whole
 * header (2-byte prologue + body) is a multiple of 8.
 */
export function padGenericExtensionBody(body: Uint8Array): Uint8Array {
  const target = 6 + Math.ceil(Math.max(0, body.length - 6) / 8) * 8;
  const padded = new Uint8Array(target);
  padded.set(body.subarray(0, Math.min(body.length, target)));
  return padded;
}

/**
 * Encode a standard "Next Header / Hdr Ext Len / body" extension header.
 * The total header length is rounded up to a multiple of 8 with zero bytes,
 * which is valid Pad1 padding for options headers.
 */
export function encodeGenericIpv6Extension(type: number, body: Uint8Array): EncodedIpv6Extension {
  const limited = body.length > 2046 ? body.subarray(0, 2046) : body;
  const padded = padGenericExtensionBody(limited);
  const bytes = new Uint8Array(2 + padded.length);

  bytes[0] = 0;
  bytes[1] = bytes.length / 8 - 1;
  bytes.set(padded, 2);

  return { type: clampByte(type), bytes };
}

/** IPv6 Jumbo Payload option (RFC 2675): type 0xC2, data length 4. */
export const IPV6_JUMBO_PAYLOAD_OPTION_TYPE = 0xc2;
export const IPV6_JUMBO_PAYLOAD_OPTION_LENGTH = 4;

/** Encode the 32-bit Jumbo Payload option value (packet length after the base header). */
export function encodeJumboPayloadOption(payloadLength: number): Uint8Array {
  const safe = clampUint32(payloadLength);
  return new Uint8Array([
    IPV6_JUMBO_PAYLOAD_OPTION_TYPE,
    IPV6_JUMBO_PAYLOAD_OPTION_LENGTH,
    (safe >>> 24) & 0xff,
    (safe >>> 16) & 0xff,
    (safe >>> 8) & 0xff,
    safe & 0xff,
  ]);
}

/**
 * Remove any existing Jumbo Payload option from a raw Hop-by-Hop option
 * sequence. Other options (and Pad1 bytes) are preserved byte-for-byte.
 */
export function stripJumboPayloadOption(options: Uint8Array): Uint8Array {
  const kept: number[] = [];
  let index = 0;

  while (index < options.length) {
    const type = options[index] ?? 0;

    if (type === 0) {
      // Pad1 is a single zero byte and has no length field.
      kept.push(0);
      index += 1;
      continue;
    }

    const length = options[index + 1];
    const end = index + 2 + (length ?? 0);
    if (length === undefined || end > options.length) {
      // Malformed tail: keep it so validation/editing can surface the problem.
      for (let cursor = index; cursor < options.length; cursor += 1) {
        kept.push(options[cursor] ?? 0);
      }
      break;
    }

    if (type !== IPV6_JUMBO_PAYLOAD_OPTION_TYPE) {
      for (let cursor = index; cursor < end; cursor += 1) {
        kept.push(options[cursor] ?? 0);
      }
    }
    index = end;
  }

  return new Uint8Array(kept);
}

/** Read the Jumbo Payload option value from a raw option sequence, if present. */
export function readJumboPayloadOption(options: Uint8Array): number | null {
  let index = 0;

  while (index < options.length) {
    const type = options[index] ?? 0;
    if (type === 0) {
      index += 1;
      continue;
    }

    const length = options[index + 1];
    if (length === undefined) {
      return null;
    }
    const end = index + 2 + length;
    if (end > options.length) {
      return null;
    }

    if (
      type === IPV6_JUMBO_PAYLOAD_OPTION_TYPE &&
      length === IPV6_JUMBO_PAYLOAD_OPTION_LENGTH
    ) {
      return (
        (((options[index + 2] ?? 0) << 24) >>> 0) +
        ((options[index + 3] ?? 0) << 16) +
        ((options[index + 4] ?? 0) << 8) +
        (options[index + 5] ?? 0)
      );
    }

    index = end;
  }

  return null;
}

export interface Ipv6JumboPayloadResult {
  /** Extension chain with the Jumbo Payload option applied. */
  extensions: EncodedIpv6Extension[];
  /** Synthetic Hop-by-Hop header added at the front, if the chain had none. */
  added: EncodedIpv6Extension | null;
  /** Index of an existing Hop-by-Hop header that absorbed the option. */
  mergedIntoIndex: number | null;
}

/**
 * Apply RFC 2675 jumbogram framing to an extension chain.
 *
 * The Jumbo Payload option must live in the first Hop-by-Hop Options header.
 * If the chain already has one, the option is merged into it (replacing any
 * stale Jumbo Payload option); otherwise a synthetic Hop-by-Hop header is
 * prepended. The caller is responsible for writing Payload Length = 0.
 */
export function applyJumboPayload(
  extensions: readonly EncodedIpv6Extension[],
  payloadLength: number,
): Ipv6JumboPayloadResult {
  const option = encodeJumboPayloadOption(payloadLength);
  const hopIndex = extensions.findIndex((extension) => extension.type === 0);

  if (hopIndex === -1) {
    const added = encodeGenericIpv6Extension(0, option);
    return {
      extensions: [
        added,
        ...extensions.map((extension) => ({
          type: extension.type,
          bytes: new Uint8Array(extension.bytes),
        })),
      ],
      added,
      mergedIntoIndex: null,
    };
  }

  const merged = extensions.map((extension, index) => {
    if (index !== hopIndex) {
      return { type: extension.type, bytes: new Uint8Array(extension.bytes) };
    }

    const options = stripJumboPayloadOption(extension.bytes.slice(2));
    const withJumbo = new Uint8Array(options.length + option.length);
    withJumbo.set(options, 0);
    withJumbo.set(option, options.length);

    return encodeGenericIpv6Extension(0, withJumbo);
  });

  return { extensions: merged, added: null, mergedIntoIndex: hopIndex };
}

export function encodeRoutingExtension(
  routingType: number,
  segmentsLeft: number,
  data: Uint8Array,
): EncodedIpv6Extension {
  const body = new Uint8Array(2 + data.length);
  body[0] = clampByte(routingType);
  body[1] = clampByte(segmentsLeft);
  body.set(data.subarray(0, 2044), 2);
  return encodeGenericIpv6Extension(43, body);
}

export function encodeMobilityExtension(
  mobilityType: number,
  checksum: number,
  data: Uint8Array,
): EncodedIpv6Extension {
  const body = new Uint8Array(4 + data.length);
  body[0] = clampByte(mobilityType);
  body[1] = 0;
  body[2] = clampByte(checksum >>> 8);
  body[3] = clampByte(checksum & 0xff);
  body.set(data.subarray(0, 2042), 4);
  return encodeGenericIpv6Extension(135, body);
}

/**
 * Authentication Header (type 51). Its Payload Len field counts 4-octet units
 * minus 2 and covers the whole AH header, including the variable ICV.
 */
export function encodeAhExtension(
  spi: number,
  sequence: number,
  icv: Uint8Array,
): EncodedIpv6Extension {
  const limited = icv.subarray(0, 1016);
  const paddedLength = Math.ceil(limited.length / 4) * 4;
  const bytes = new Uint8Array(12 + paddedLength);

  bytes[0] = 0;
  bytes[1] = bytes.length / 4 - 2;
  bytes[2] = 0;
  bytes[3] = 0;
  writeUint32(bytes, 4, spi);
  writeUint32(bytes, 8, sequence);
  bytes.set(limited, 12);

  return { type: 51, bytes };
}

/**
 * Fragment header (type 44), fixed at 8 octets. Fragments are expressed in
 * bytes in the UI but stored as a 13-bit offset in 8-byte units.
 */
export function encodeFragmentExtension(
  fragmentOffsetBytes: number,
  moreFragments: boolean,
  identification: number,
): EncodedIpv6Extension {
  const safeOffset = Number.isFinite(fragmentOffsetBytes)
    ? Math.min(0x1fff, Math.max(0, Math.trunc(fragmentOffsetBytes / 8)))
    : 0;
  const bytes = new Uint8Array(8);

  bytes[0] = 0;
  bytes[2] = (safeOffset >>> 5) & 0xff;
  bytes[3] = ((safeOffset & 0x1f) << 3) | (moreFragments ? 1 : 0);
  writeUint32(bytes, 4, identification);

  return { type: 44, bytes };
}

/**
 * Fill each extension header's leading Next Header byte. The last extension
 * points at the final upper-layer protocol (or No Next Header, 59).
 */
export function applyIpv6NextHeaderChain(
  extensions: readonly EncodedIpv6Extension[],
  finalNextHeader: number,
): EncodedIpv6Extension[] {
  const finalType = clampByte(finalNextHeader);

  return extensions.map((extension, index) => {
    const bytes = new Uint8Array(extension.bytes);
    if (bytes.length > 0) {
      const nextType =
        index + 1 < extensions.length
          ? clampByte(extensions[index + 1]?.type ?? finalType)
          : finalType;
      bytes[0] = nextType;
    }
    return { type: clampByte(extension.type), bytes };
  });
}

export function concatenateIpv6Extensions(
  extensions: readonly EncodedIpv6Extension[],
): Uint8Array {
  const total = extensions.reduce((sum, extension) => sum + extension.bytes.length, 0);
  const bytes = new Uint8Array(total);
  let offset = 0;

  for (const extension of extensions) {
    bytes.set(extension.bytes, offset);
    offset += extension.bytes.length;
  }

  return bytes;
}

/**
 * Next Header values this tool knows how to walk. Types 253 and 254 are the
 * experimental extension-header values and use the generic `Hdr Ext Len`
 * layout. Unknown values stop the chain and are treated as the upper layer.
 */
export function isIpv6ExtensionHeaderType(type: number): boolean {
  return (
    type === 0 ||
    type === 43 ||
    type === 44 ||
    type === 51 ||
    type === 60 ||
    type === 135 ||
    type === 139 ||
    type === 140 ||
    type === 253 ||
    type === 254
  );
}

export interface ParsedIpv6ExtensionChain {
  extensions: EncodedIpv6Extension[];
  /** Next Header value after the last parsed extension. */
  finalNextHeader: number;
  /** Offset of the upper-layer payload in the packet. */
  payloadOffset: number;
}

function ipv6ExtensionLength(type: number, bytes: Uint8Array, offset: number): number {
  if (type === 44) {
    return 8;
  }
  if (type === 51) {
    // AH: Payload Len counts 4-octet units minus 2.
    return ((bytes[offset + 1] ?? 0) + 2) * 4;
  }
  // Generic extension headers: Hdr Ext Len counts 8-octet units minus 1.
  return ((bytes[offset + 1] ?? 0) + 1) * 8;
}

/**
 * Walk a raw IPv6 packet's extension chain starting at byte 40. Recognized
 * extension headers are returned as complete byte slices. Parsing stops at the
 * first Next Header value that is not a known extension type (for example TCP,
 * UDP or ESP); the remaining bytes are the upper-layer payload.
 */
export function parseIpv6ExtensionChain(packet: Uint8Array): ParsedIpv6ExtensionChain {
  if (packet.length < 40) {
    throw new Error('An IPv6 base header needs 40 bytes.');
  }

  const extensions: EncodedIpv6Extension[] = [];
  let offset = 40;
  let nextHeader = packet[6] ?? 0;

  while (isIpv6ExtensionHeaderType(nextHeader)) {
    const available = packet.length - offset;
    const length = ipv6ExtensionLength(nextHeader, packet, offset);

    if (length < 8) {
      throw new Error(`IPv6 extension header type ${nextHeader} has an invalid length.`);
    }
    if (available < length) {
      throw new Error(
        `IPv6 extension header type ${nextHeader} is truncated: needs ${length} bytes, only ${available} remain.`,
      );
    }

    const bytes = packet.slice(offset, offset + length);
    extensions.push({ type: nextHeader, bytes });
    nextHeader = bytes[0] ?? 0;
    offset += length;
  }

  return {
    extensions,
    finalNextHeader: nextHeader,
    payloadOffset: offset,
  };
}


function extensionTypeLabel(type: number): string {
  const option = IPV6_EXTENSION_KINDS.find((candidate) => candidate.type === type);
  if (option === undefined) {
    return `Extension type ${type}`;
  }
  return `${option.label.replace(/^\d+ - /, '')} (type ${type})`;
}

/**
 * Semantic checks for an extension chain.
 *
 * Per IPv6, every extension header is optional and should occur at most once,
 * except Destination Options (type 60), which may occur twice. This function
 * reports violations by encoded type, so a custom extension that reuses type
 * 43 counts as a second Routing header.
 */
export function validateIpv6ExtensionChain(
  extensions: readonly EncodedIpv6Extension[],
): Ipv6ExtensionChainIssue[] {
  const issues: Ipv6ExtensionChainIssue[] = [];
  const counts = new Map<number, number>();

  for (const extension of extensions) {
    counts.set(extension.type, (counts.get(extension.type) ?? 0) + 1);
  }

  for (const [type, count] of counts) {
    const limit = type === 60 ? 2 : 1;
    if (count > limit) {
      issues.push({
        severity: 'error',
        message:
          type === 60
            ? `Destination Options (type 60) may appear at most twice per packet; this chain has ${count}.`
            : `${extensionTypeLabel(type)} may appear at most once per packet; this chain has ${count}.`,
      });
    }
  }

  if (extensions.length > IPV6_EXTENSION_MAX_HEADERS) {
    issues.push({
      severity: 'error',
      message: `Extension chains are capped at ${IPV6_EXTENSION_MAX_HEADERS} headers in this tool; remove ${
        extensions.length - IPV6_EXTENSION_MAX_HEADERS
      } to continue.`,
    });
  } else if (extensions.length > IPV6_EXTENSION_LONG_CHAIN_THRESHOLD) {
    issues.push({
      severity: 'error',
      message: `This chain has ${extensions.length} extension headers. That is unusually long for a real IPv6 packet and is probably a mistake; most packets use only a few.`,
    });
  }

  return issues;
}

