import { Ipv4Pdu, type Ipv4PduFields } from './ipv4';
import { Ipv6Pdu } from './ipv6';
import {
  applyIpv6NextHeaderChain,
  applyJumboPayload,
  encodeAhExtension,
  encodeFragmentExtension,
  encodeGenericIpv6Extension,
  encodeMobilityExtension,
  encodeRoutingExtension,
  type EncodedIpv6Extension,
} from './ipv6Extensions';

export type PduGalleryFamily = 'ipv4' | 'ipv6';

export interface PduGalleryCase {
  id: string;
  family: PduGalleryFamily;
  name: string;
  /** One-line description shown in the case list. */
  summary: string;
  description: string;
  /** Short field-by-field notes shown in the detail pane. */
  highlights: readonly string[];
  /** Exact wire bytes, produced by the same encoders the builders use. */
  bytes: Uint8Array;
  /** The builder still emits these bytes, but flags the packet as broken. */
  invalidByDesign?: boolean;
}

const DE_AD_BE_EF = new Uint8Array([0xde, 0xad, 0xbe, 0xef]);
const JUMBO_PAYLOAD = new Uint8Array(70_000).fill(0xab);

function ipv4Bytes(fields: Partial<Ipv4PduFields>): Uint8Array {
  return new Ipv4Pdu(fields).toByteArray();
}

interface Ipv6BytesFields {
  nextHeader: number;
  extensions?: readonly EncodedIpv6Extension[];
  payload?: Uint8Array;
  payloadLength?: number;
}

function ipv6Bytes({
  nextHeader,
  extensions = [],
  payload = new Uint8Array(0),
  payloadLength,
}: Ipv6BytesFields): Uint8Array {
  const chain = applyIpv6NextHeaderChain(extensions, nextHeader);
  const computedLength =
    chain.reduce((sum, extension) => sum + extension.bytes.length, 0) + payload.length;

  return new Ipv6Pdu({
    nextHeader,
    payloadLength: payloadLength ?? computedLength,
    extensions: chain,
    payload,
  }).toByteArray();
}

/**
 * RFC 2675 framing: Payload Length is zero and a 32-bit Jumbo Payload option
 * carries the extension + payload length. The two passes account for a
 * synthetic (or merged) Hop-by-Hop header in the option value.
 */
function jumbogramBytes(
  baseExtensions: readonly EncodedIpv6Extension[],
  payload: Uint8Array,
): Uint8Array {
  const provisional = applyJumboPayload(baseExtensions, 0);
  const provisionalLength =
    provisional.extensions.reduce((sum, extension) => sum + extension.bytes.length, 0) +
    payload.length;
  const jumbo = applyJumboPayload(baseExtensions, provisionalLength);

  return new Ipv6Pdu({
    nextHeader: 17,
    payloadLength: 0,
    extensions: jumbo.extensions,
    payload,
  }).toByteArray();
}

const routerAlert = encodeGenericIpv6Extension(0, new Uint8Array([0x05, 0x02, 0x00, 0x00]));
const routingSrh = encodeRoutingExtension(4, 2, new Uint8Array([0x01, 0x00, 0x00, 0x00]));
const fragmentHeader = encodeFragmentExtension(16, true, 0x01020304);
const authenticationHeader = encodeAhExtension(
  0x01020304,
  0x05060708,
  new Uint8Array([0x01, 0x02, 0x03]),
);
const destinationOne = encodeGenericIpv6Extension(60, new Uint8Array([0x01]));
const destinationTwo = encodeGenericIpv6Extension(60, new Uint8Array([0x01, 0x02]));
const mobilityHeader = encodeMobilityExtension(2, 0xabcd, new Uint8Array([0xff, 0xee, 0xdd]));
const hipHeader = encodeGenericIpv6Extension(139, new Uint8Array([1, 2, 3, 4]));
const shim6Header = encodeGenericIpv6Extension(140, new Uint8Array([0xaa, 0xbb]));
const customHeader = encodeGenericIpv6Extension(253, new Uint8Array([0xde, 0xad]));

/**
 * Edge cases shown in the PDU gallery. Every entry is built at runtime from
 * the project's own encoders, so the gallery preview and the builder can
 * never drift apart.
 */
export const PDU_GALLERY_CASES: readonly PduGalleryCase[] = [
  {
    id: 'ipv4-minimal',
    family: 'ipv4',
    name: 'Minimal IPv4 header',
    summary: 'Smallest valid IPv4 PDU: a 20-byte header with no options or payload.',
    description:
      'Version 4 and IHL 5 make a 20-byte header. Total length is also 20, so nothing follows. The automatically computed checksum covers only the header.',
    highlights: [
      '45 = version 4 + IHL 5 (5 × 4 = 20 bytes)',
      'Total length 00 14 = 20; no payload follows',
      '40 06 F9 90 = TTL 64, protocol TCP, auto checksum',
    ],
    bytes: ipv4Bytes({}),
  },
  {
    id: 'ipv4-options',
    family: 'ipv4',
    name: 'IPv4 with Router Alert option',
    summary: 'IHL 6 adds a 4-byte option, and the checksum covers it.',
    description:
      'Adding an option row raises IHL from 5 to 6, so the header grows to 24 bytes. The final four bytes are a Router Alert option with value 0.',
    highlights: [
      '46 = version 4 + IHL 6',
      'Total length 00 18 = 24, including the option',
      '94 04 00 00 = Router Alert option',
      'Checksum includes the option bytes',
    ],
    bytes: ipv4Bytes({
      ihl: 6,
      totalLength: 24,
      options: new Uint8Array([0x94, 0x04, 0x00, 0x00]),
    }),
  },
  {
    id: 'ipv4-max-options',
    family: 'ipv4',
    name: 'IPv4 maximum header (IHL 15)',
    summary: 'A 60-byte header — the largest size IPv4 can express.',
    description:
      'IHL 15 means 15 × 4 = 60 header bytes, the maximum. All 40 option bytes here are NOP (01), which is valid padding but deliberately repetitive.',
    highlights: [
      '4F = version 4 + IHL 15',
      'Total length 00 3C = 60',
      '40 option bytes, or 10 editable four-byte rows',
      'No payload follows',
    ],
    bytes: ipv4Bytes({
      ihl: 15,
      totalLength: 60,
      options: new Uint8Array(40).fill(0x01),
    }),
  },
  {
    id: 'ipv4-payload',
    family: 'ipv4',
    name: 'IPv4 with payload',
    summary: 'Auto total length includes the payload; the checksum does not.',
    description:
      'Protocol is UDP and total length is 24 = 20-byte header + DE AD BE EF. IPv4 total length covers header plus payload, while the header checksum covers only the header.',
    highlights: [
      '00 18 = total length 24',
      '11 = UDP',
      'DE AD BE EF is appended after the header',
      'Checksum F9 81 is computed over the 20 header bytes only',
    ],
    bytes: ipv4Bytes({
      totalLength: 24,
      protocol: 17,
      payload: DE_AD_BE_EF,
    }),
  },
  {
    id: 'ipv4-df',
    family: 'ipv4',
    name: "IPv4 Don't Fragment (DF)",
    summary: 'DF is set while MF is clear, so routers must not fragment the packet.',
    description:
      'Byte 6 is 40, setting the DF bit. The fragment offset stays 0, and this example remains header-only.',
    highlights: [
      '40 in byte 6 = DF set',
      'Byte 7 = 00, fragment offset 0',
      'Reserved and MF are clear',
      'Toggling DF changes the flag byte and the checksum',
    ],
    bytes: ipv4Bytes({
      totalLength: 20,
      flags: { reserved: false, df: true, mf: false },
      fragmentOffsetBytes: 0,
      protocol: 17,
    }),
  },
  {
    id: 'ipv4-fragment',
    family: 'ipv4',
    name: 'IPv4 fragment (MF, offset 16)',
    summary: 'MF is set with a non-zero fragment offset.',
    description:
      'Identification is 0x1234, MF is set, and the 13-bit offset is 2 units × 8 = 16 bytes. This case is header-only; a real non-final fragment would carry payload.',
    highlights: [
      '12 34 = identification 0x1234',
      '20 02 = MF plus fragment offset 16 bytes',
      'Offsets are stored in 8-byte units, up to 65,528 bytes',
      'Reserved and DF bits are clear',
    ],
    bytes: ipv4Bytes({
      totalLength: 20,
      identification: 0x1234,
      flags: { reserved: false, df: false, mf: true },
      fragmentOffsetBytes: 16,
      protocol: 17,
    }),
  },
  {
    id: 'ipv4-manual-mismatch',
    family: 'ipv4',
    name: 'Mismatched IPv4 length and checksum',
    summary: 'Invalid by design: manual fields disagree with the actual bytes.',
    description:
      'Auto total length and auto checksum are off. The header claims a 49-byte packet and shows a manual checksum of 0xBEEF, while the exported PDU is only 20 bytes.',
    highlights: [
      '00 31 = declared total length 49, but the PDU is 20 bytes',
      'BE EF = manual checksum, not the computed one',
      'Both auto toggles must be off in the builder',
      'The preview keeps the mismatch so parsers can be tested',
    ],
    bytes: ipv4Bytes({
      totalLength: 0x31,
      checksum: 0xbeef,
    }),
    invalidByDesign: true,
  },
  {
    id: 'ipv6-minimal',
    family: 'ipv6',
    name: 'Minimal IPv6 header',
    summary: 'A 40-byte base header with Payload Length 0.',
    description:
      'The smallest valid IPv6 PDU. Traffic Class and Flow Label are zero, Next Header is TCP (6), and no extension headers or payload follow.',
    highlights: [
      '60 = version 6, Traffic Class 0, high Flow Label bits 0',
      'Payload Length 00 00',
      '06 = Next Header TCP; 40 = Hop Limit 64',
      'Source 2001:db8::1, destination 2001:db8::2',
    ],
    bytes: ipv6Bytes({ nextHeader: 6 }),
  },
  {
    id: 'ipv6-payload',
    family: 'ipv6',
    name: 'IPv6 with payload',
    summary: 'Payload Length counts everything after the 40-byte base header.',
    description:
      'The 4-byte payload DE AD BE EF is appended after the base header. The base header itself is never included in Payload Length.',
    highlights: [
      '00 04 = Payload Length 4',
      '11 = UDP',
      'DE AD BE EF follows the 40-byte base header',
      'Total packet size 44 bytes',
    ],
    bytes: ipv6Bytes({ nextHeader: 17, payload: DE_AD_BE_EF }),
  },
  {
    id: 'ipv6-no-next-header',
    family: 'ipv6',
    name: 'IPv6 No Next Header (59)',
    summary: 'Next Header 59 explicitly says nothing follows.',
    description:
      'Payload Length is 0 and the Next Header value 59 closes the packet. This is useful for an intentionally empty IPv6 header or for parser testing.',
    highlights: [
      '3B = 59, No Next Header',
      'Payload Length 00 00',
      'The packet ends after the 40-byte base header',
    ],
    bytes: ipv6Bytes({ nextHeader: 59 }),
  },
  {
    id: 'ipv6-hop-by-hop',
    family: 'ipv6',
    name: 'IPv6 Hop-by-Hop + Router Alert',
    summary: 'A first extension header, chained before the upper-layer protocol.',
    description:
      'The base Next Header points at a Hop-by-Hop Options header, which carries the Router Alert option and is padded to 8 bytes. The extension then points at UDP.',
    highlights: [
      'Base Next Header 00 = Hop-by-Hop',
      'Extension 11 00 05 02 00 00 00 00',
      'Hdr Ext Len 0 means the header is 8 bytes',
      '05 02 00 00 = Router Alert; Hop-by-Hop should be first',
    ],
    bytes: ipv6Bytes({
      nextHeader: 17,
      extensions: [routerAlert],
      payload: new Uint8Array([0xde, 0xad]),
    }),
  },
  {
    id: 'ipv6-routing',
    family: 'ipv6',
    name: 'IPv6 Routing header (SRH type 4)',
    summary: 'Routing Type 4 with 2 segments left and raw type data.',
    description:
      'The Routing template stores Routing Type and Segments Left explicitly, then appends raw type-specific data. Type 4 is Segment Routing (SRH).',
    highlights: [
      '2B = 43 Routing',
      '04 = Routing Type 4 (SRH)',
      '02 = segments left',
      'Type-specific data 01 00 00 00',
    ],
    bytes: ipv6Bytes({ nextHeader: 6, extensions: [routingSrh] }),
  },
  {
    id: 'ipv6-fragment',
    family: 'ipv6',
    name: 'IPv6 Fragment header',
    summary: 'A fixed 8-byte extension whose offset is stored in 8-byte units.',
    description:
      'Next Header is 44. The offset is entered in bytes and stored in 8-byte units; this example uses 16 bytes, sets the M flag, and gives the fragment ID 0x01020304.',
    highlights: [
      '2C = 44 Fragment; extension 11 00 00 11 01 02 03 04',
      '00 11 = offset 16 bytes plus the M flag',
      '01 02 03 04 = 32-bit fragment identification',
      'A Fragment header cannot coexist with a jumbogram',
    ],
    bytes: ipv6Bytes({
      nextHeader: 17,
      extensions: [fragmentHeader],
      payload: new Uint8Array([0xde, 0xad]),
    }),
  },
  {
    id: 'ipv6-ah',
    family: 'ipv6',
    name: 'IPv6 Authentication Header (AH)',
    summary: 'Payload Len counts 4-byte units minus 2, and the ICV is padded.',
    description:
      'The AH template takes SPI and sequence as 32-bit values plus a raw ICV. The header length is derived automatically and the ICV is zero-padded to a 4-byte boundary.',
    highlights: [
      '33 = 51 AH; Payload Len 02 => 16 bytes',
      'SPI 01 02 03 04, sequence 05 06 07 08',
      'ICV is 01 02 03 plus one zero pad byte',
      'The ICV field is not cryptographically computed',
    ],
    bytes: ipv6Bytes({ nextHeader: 6, extensions: [authenticationHeader] }),
  },
  {
    id: 'ipv6-destination-twice',
    family: 'ipv6',
    name: 'IPv6 Destination Options twice',
    summary: 'The one extension type the builder allows to appear twice.',
    description:
      'Two Destination Options headers appear in sequence. Every other extension type may appear at most once; a duplicate would be an error.',
    highlights: [
      'First header 3C 00 01 00 00 00 00 00 points at the second',
      'Second header 11 00 01 02 00 00 00 00 points at UDP',
      'Option data 01 then 01 02, padded with zeros',
      'Duplicates are allowed only for type 60',
    ],
    bytes: ipv6Bytes({
      nextHeader: 17,
      extensions: [destinationOne, destinationTwo],
    }),
  },
  {
    id: 'ipv6-mobility',
    family: 'ipv6',
    name: 'IPv6 Mobility header',
    summary: 'Mobility type, manual checksum and padded type-specific data.',
    description:
      'The Mobility template exposes the mobility type, a manual 16-bit checksum, and raw type-specific data. The builder does not compute the mobility checksum.',
    highlights: [
      '87 = 135 Mobility; header is 16 bytes',
      '02 = mobility type',
      'AB CD = manual checksum',
      'FF EE DD plus padding fills the header',
    ],
    bytes: ipv6Bytes({ nextHeader: 6, extensions: [mobilityHeader] }),
  },
  {
    id: 'ipv6-hip',
    family: 'ipv6',
    name: 'IPv6 HIP header',
    summary: 'Raw HIP body after Next Header and Hdr Ext Len.',
    description:
      'The HIP template takes raw bytes and wraps them in the generic 8-octet extension layout, padding the body with zeros.',
    highlights: [
      '8B = 139 HIP',
      'Hdr Ext Len 0 => 8-byte header',
      'Body 01 02 03 04 plus zero padding',
    ],
    bytes: ipv6Bytes({ nextHeader: 6, extensions: [hipHeader] }),
  },
  {
    id: 'ipv6-shim6',
    family: 'ipv6',
    name: 'IPv6 Shim6 header',
    summary: 'Raw Shim6 body with generic 8-octet padding.',
    description:
      'Shim6 (type 140) uses the same raw-body template as HIP. The example body is two bytes, padded to fill an 8-byte header.',
    highlights: [
      '8C = 140 Shim6',
      'Body AA BB plus zero padding',
      'Generic Hdr Ext Len rules apply',
    ],
    bytes: ipv6Bytes({ nextHeader: 6, extensions: [shim6Header] }),
  },
  {
    id: 'ipv6-custom-253',
    family: 'ipv6',
    name: 'Custom experimental extension (253)',
    summary: 'Any Next Header value with a raw body.',
    description:
      'The custom template accepts the experimental values 253/254 or any unassigned Next Header type. Length and padding follow the generic extension rules.',
    highlights: [
      'FD = 253 (experimental)',
      'Body DE AD plus zero padding',
      'Next Header bytes are still rewritten automatically',
    ],
    bytes: ipv6Bytes({
      nextHeader: 17,
      extensions: [customHeader],
    }),
  },
  {
    id: 'ipv6-mixed-chain',
    family: 'ipv6',
    name: 'IPv6 mixed extension chain',
    summary: 'Hop-by-Hop → Routing → Fragment → AH → Destination ×2 → UDP.',
    description:
      'A full chain that exercises every chaining rule. Next Header links are generated automatically from the base header through each extension to the final UDP payload.',
    highlights: [
      'Payload Length 00 3C = 60 = 56 extension + 4 payload',
      'Destination Options appears twice',
      'Every link byte is rewritten by the chain helper',
      'Total packet size 100 bytes',
    ],
    bytes: ipv6Bytes({
      nextHeader: 17,
      extensions: [
        routerAlert,
        routingSrh,
        fragmentHeader,
        authenticationHeader,
        destinationOne,
        destinationTwo,
      ],
      payload: DE_AD_BE_EF,
    }),
  },
  {
    id: 'ipv6-jumbogram',
    family: 'ipv6',
    name: 'IPv6 jumbogram (auto Hop-by-Hop)',
    summary: 'A payload over 65,535 bytes triggers RFC 2675 framing.',
    description:
      'A 70,000-byte payload forces Payload Length to 0 and a synthetic Hop-by-Hop header carrying the 32-bit Jumbo Payload option. The option value 70,008 counts the 8-byte extension plus the payload.',
    highlights: [
      'Base Payload Length 00 00',
      'Jumbo Payload option C2 04 00 01 11 78 = 70,008',
      'Hop-by-Hop header is added automatically',
      'RFC 2675 forbids Fragment headers in a jumbogram',
    ],
    bytes: jumbogramBytes([], JUMBO_PAYLOAD),
  },
  {
    id: 'ipv6-jumbogram-merged',
    family: 'ipv6',
    name: 'Jumbogram merged into existing Hop-by-Hop',
    summary: 'Existing options are preserved and the Jumbo option is appended.',
    description:
      'When a Hop-by-Hop header already exists, the builder strips any stale Jumbo Payload option and appends a fresh one instead of adding a second Hop-by-Hop header.',
    highlights: [
      'Existing Router Alert option is preserved',
      'Merged header grows to 16 bytes',
      'Option value 70,016 = 16 extension + 70,000 payload',
      'The Hop-by-Hop header must remain first',
    ],
    bytes: jumbogramBytes([routerAlert], JUMBO_PAYLOAD),
  },
  {
    id: 'ipv6-jumbogram-fragment',
    family: 'ipv6',
    name: 'Jumbogram + Fragment (invalid)',
    summary: 'Invalid by design: RFC 2675 forbids fragmenting a jumbogram.',
    description:
      'The builder still emits the bytes so the conflict can be inspected, but shows a warning. A Fragment header appears after the Hop-by-Hop header while the packet remains a jumbogram.',
    highlights: [
      'Fragment header at offset 0x30',
      'Jumbo option value 70,016',
      'Builder warns to remove Fragment or shrink the payload',
      'Not a legal RFC 2675 packet',
    ],
    bytes: jumbogramBytes([fragmentHeader], JUMBO_PAYLOAD),
    invalidByDesign: true,
  },
  {
    id: 'ipv6-manual-payload-mismatch',
    family: 'ipv6',
    name: 'Mismatched IPv6 Payload Length',
    summary: 'Invalid by design: the field says 32 bytes, the payload is 4.',
    description:
      'Auto Payload Length is off. The base header declares 32 bytes but only the 4-byte payload follows, so the exported packet is 44 bytes.',
    highlights: [
      '00 20 = declared Payload Length 32',
      'Actual trailing bytes are only DE AD BE EF',
      'Manual mode preserves the mismatch',
    ],
    bytes: new Ipv6Pdu({
      nextHeader: 17,
      payloadLength: 0x20,
      payload: DE_AD_BE_EF,
    }).toByteArray(),
    invalidByDesign: true,
  },
];
