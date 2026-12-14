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

/** RFC 894 (IPv4) and RFC 2464 (IPv6) require a 46-octet minimum Ethernet data field. */
export const ETHERNET_MIN_DATA_FIELD_BYTES = 46;

export interface PduGalleryEthernetInfo {
  rfc: 'RFC 894' | 'RFC 2464';
  etherType: number;
  etherTypeLabel: string;
  minimumDataBytes: number;
  /** Zero padding octets required after the IP datagram to reach 46 octets. */
  paddingBytes: number;
  /** Padding octets physically shown at the end of the preview. */
  shownPaddingBytes: number;
  /** Bytes shown in the Ethernet data field preview (IP datagram plus shown padding). */
  dataField: Uint8Array;
  note: string;
}

export interface PduGalleryCase {
  id: string;
  family: PduGalleryFamily;
  name: string;
  /** One-line description shown in the case list. */
  summary: string;
  description: string;
  /** Short field-by-field notes shown in the detail pane. */
  highlights: readonly string[];
  /** Exact IP wire bytes, produced by the same encoders the builders use. */
  bytes: Uint8Array;
  /** The builder still emits these bytes, but flags the packet as broken. */
  invalidByDesign?: boolean;
  /**
   * Optional RFC 894 (IPv4) or RFC 2464 (IPv6) Ethernet padding shown after the
   * IP datagram in the gallery preview. These bytes are link-layer only and are
   * never loaded into the IP builder.
   */
  linkPadding?: Uint8Array;
  /** Overrides the generated Ethernet-framing note for special cases. */
  ethernetNote?: string;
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

function defaultEthernetNote(
  pduCase: PduGalleryCase,
  paddingBytes: number,
): string {
  const dataNote =
    paddingBytes > 0
      ? `The ${pduCase.bytes.length}-byte IP datagram is followed by ${paddingBytes} zero padding octets so the Ethernet data field reaches the ${ETHERNET_MIN_DATA_FIELD_BYTES}-octet minimum.`
      : `The ${pduCase.bytes.length}-byte IP datagram already meets the ${ETHERNET_MIN_DATA_FIELD_BYTES}-octet minimum, so no Ethernet padding is required.`;
  const invalidNote = pduCase.invalidByDesign
    ? ' This case is invalid by design, so it is not a conforming Ethernet encapsulation as shown.'
    : '';

  if (pduCase.family === 'ipv4') {
    return `RFC 894 carries IPv4 in an Ethernet frame with EtherType 0x0800. ${dataNote}${invalidNote} Ethernet padding is not counted in the IPv4 Total Length field and is discarded by the IP receiver.`;
  }

  return `RFC 894 applies to IPv4 only; IPv6 over Ethernet uses RFC 2464 with EtherType 0x86DD. ${dataNote}${invalidNote} The same 46-octet Ethernet data minimum and link-layer-only padding rules apply.`;
}

/**
 * RFC 894 / RFC 2464 framing details for one gallery case. The IP datagram is
 * kept separate from any Ethernet padding so "Open in builder" never imports
 * link-layer bytes into the IP header.
 */
export function getPduGalleryEthernetInfo(
  pduCase: PduGalleryCase,
): PduGalleryEthernetInfo {
  const isIpv4 = pduCase.family === 'ipv4';
  const rfc = isIpv4 ? 'RFC 894' : 'RFC 2464';
  const etherType = isIpv4 ? 0x0800 : 0x86dd;
  const paddingBytes = Math.max(
    0,
    ETHERNET_MIN_DATA_FIELD_BYTES - pduCase.bytes.length,
  );
  const linkPadding = pduCase.linkPadding ?? new Uint8Array(0);
  let dataField = pduCase.bytes;

  if (linkPadding.length > 0) {
    dataField = new Uint8Array(pduCase.bytes.length + linkPadding.length);
    dataField.set(pduCase.bytes);
    dataField.set(linkPadding, pduCase.bytes.length);
  }

  return {
    rfc,
    etherType,
    etherTypeLabel: `0x${etherType.toString(16).toUpperCase().padStart(4, '0')}`,
    minimumDataBytes: ETHERNET_MIN_DATA_FIELD_BYTES,
    paddingBytes,
    shownPaddingBytes: linkPadding.length,
    dataField,
    note: pduCase.ethernetNote ?? defaultEthernetNote(pduCase, paddingBytes),
  };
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
    ethernetNote:
      'RFC 894 carries IPv4 in an Ethernet frame with EtherType 0x0800. This case is invalid by design: Total Length declares 49 bytes while only 20 IP bytes exist, so it is not a conforming RFC 894 packet. A valid 20-byte IPv4 datagram would need 26 zero padding octets to reach the 46-octet Ethernet data minimum.',
  },
  {
    id: 'ipv4-ethernet-padding',
    family: 'ipv4',
    name: 'IPv4 padded to 46-octet Ethernet minimum (RFC 894)',
    summary: '20-byte IPv4 header plus 26 zero octets so the Ethernet data field reaches 46.',
    description:
      'RFC 894 requires the Ethernet data field to contain at least 46 octets. This 20-byte IPv4 datagram is followed by 26 zero padding octets at the end, producing a 46-octet Ethernet data field. Total Length remains 20 because Ethernet padding is not part of the IP datagram.',
    highlights: [
      'IPv4 Total Length 00 14 stays 20; the 26 zero octets are not IP payload',
      '20-byte IPv4 datagram + 26 zero padding octets = 46-octet Ethernet data minimum',
      'Ethernet EtherType is 0x0800; the 14-byte Ethernet header and 4-byte FCS make a 64-byte minimum frame',
      'Padding is link-layer only: it is excluded from Total Length and the IPv4 header checksum',
      'Open in builder loads the 20-byte IPv4 datagram without the 26 padding octets',
    ],
    bytes: ipv4Bytes({}),
    linkPadding: new Uint8Array(
      ETHERNET_MIN_DATA_FIELD_BYTES - 20,
    ),
    ethernetNote:
      'RFC 894 carries IPv4 in an Ethernet frame with EtherType 0x0800. The IPv4 datagram is 20 bytes and keeps Total Length 00 14; 26 zero octets follow it at the end so the Ethernet data field is exactly the 46-octet minimum. Those 26 octets are Ethernet padding, not IP payload: they are not counted in Total Length or covered by the IPv4 header checksum, and IP receivers discard them.',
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
  {
    id: 'ipv6-ethernet-padding',
    family: 'ipv6',
    name: 'IPv6 No Next Header padded to 46-octet Ethernet minimum (RFC 2464)',
    summary:
      'Synthetic but valid 40-byte No Next Header IPv6 packet plus 6 zero Ethernet padding octets.',
    description:
      'A syntactically valid IPv6 base header with Payload Length 0 and Next Header 59 (No Next Header) is only 40 bytes. RFC 2464 pads it with 6 zero octets at the end so the Ethernet data field reaches the 46-octet minimum. This is a rare synthetic packet: ordinary IPv6 traffic carries an upper-layer header, but this form is useful for parser tests and can be used to confuse tools that do not expect an empty IPv6 datagram or mistake Ethernet padding for payload.',
    highlights: [
      '60 00 00 00 ... 3B 40 = empty IPv6 packet with Next Header 59 (No Next Header)',
      'Payload Length 00 00 stays 0; the 6 trailing zero octets are Ethernet padding, not IPv6 payload',
      '40-byte IPv6 packet + 6 zero padding octets = 46-octet Ethernet data minimum',
      'Ethernet EtherType is 0x86DD (RFC 2464); RFC 894 is IPv4-only',
      'Unusual synthetic PDU: valid IPv6, but not seen in normal traffic and easy for naive tools to mishandle',
      'Open in builder loads only the 40-byte IPv6 packet without the 6 padding octets',
    ],
    bytes: ipv6Bytes({ nextHeader: 59 }),
    linkPadding: new Uint8Array(
      ETHERNET_MIN_DATA_FIELD_BYTES - 40,
    ),
    ethernetNote:
      'RFC 894 applies to IPv4 only; IPv6 over Ethernet uses RFC 2464 with EtherType 0x86DD. This 40-byte IPv6 datagram uses Next Header 59 (No Next Header) and keeps Payload Length 00 00; 6 zero octets follow it at the end so the Ethernet data field reaches the 46-octet minimum. Those 6 octets are Ethernet padding, not IPv6 payload, and receivers discard them. The packet is syntactically valid but synthetic and rarely seen in real traffic; simple tools may mishandle it or misread the padding as upper-layer data.',
  },
];
