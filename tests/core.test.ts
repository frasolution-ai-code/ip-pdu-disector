import test from 'node:test';
import assert from 'node:assert/strict';

import { Ipv4Pdu, IPV4_MIN_HEADER_BYTES, verifyIpv4HeaderChecksum } from '../src/core/ipv4.ts';
import { Ipv6Pdu, IPV6_HEADER_BYTES } from '../src/core/ipv6.ts';
import {
  formatIpv4Address,
  formatIpv6Address,
  parseHexByte,
  parseHexBytes,
  parseIpv6Address,
  validateIntegerText,
  validateIpv4OctetGroup,
} from '../src/core/fields.ts';
import {
  bytesToHexDump,
  bytesToHexStream,
  bytesToJavaArrayString,
} from '../src/core/hex.ts';
import {
  ETHERNET_MIN_DATA_FIELD_BYTES,
  getPduGalleryEthernetInfo,
  PDU_GALLERY_CASES,
} from '../src/core/pduGallery.ts';
import {
  bytesToSavedHex,
  createSavedPdu,
  loadSavedPdus,
  parseSavedPduStorage,
  persistSavedPdus,
  SAVED_PDU_STORAGE_KEY,
  savedPduToBytes,
  serializeSavedPdus,
  updateSavedPdu,
  type SavedPduStorage,
} from '../src/core/savedPdus.ts';
import {
  applyIpv6NextHeaderChain,
  applyJumboPayload,
  encodeAhExtension,
  encodeFragmentExtension,
  encodeGenericIpv6Extension,
  encodeJumboPayloadOption,
  encodeMobilityExtension,
  encodeRoutingExtension,
  IPV6_EXTENSION_MAX_HEADERS,
  padGenericExtensionBody,
  parseIpv6ExtensionChain,
  readJumboPayloadOption,
  stripJumboPayloadOption,
  validateIpv6ExtensionChain,
} from '../src/core/ipv6Extensions.ts';

test('IPv4 checksum matches the classic RFC-style example', () => {
  const pdu = new Ipv4Pdu({
    tos: 0,
    totalLength: 0x73,
    identification: 0,
    flags: { reserved: false, df: true, mf: false },
    fragmentOffsetBytes: 0,
    ttl: 64,
    protocol: 17,
    source: [192, 168, 0, 1],
    destination: [192, 168, 0, 199],
  });

  assert.equal(pdu.computedChecksum(), 0xb861);
  assert.equal(
    bytesToHexStream(pdu.toByteArray()),
    '45 00 00 73 00 00 40 00 40 11 B8 61 C0 A8 00 01 C0 A8 00 C7',
  );
  assert.equal(pdu.verifyChecksum(), true);
});

test('IPv4 round-trips flags, fragment offset and options', () => {
  const pdu = new Ipv4Pdu({
    ihl: 6,
    totalLength: 24,
    flags: { reserved: true, df: true, mf: true },
    fragmentOffsetBytes: 16,
    options: new Uint8Array([1, 2, 3, 4]),
  });

  const bytes = pdu.toByteArray();
  assert.equal(bytes.length, 24);
  assert.equal(bytes[6], 0xe0);
  assert.equal(bytes[7], 0x02);
  assert.deepEqual([...bytes.slice(20)], [1, 2, 3, 4]);

  const parsed = Ipv4Pdu.fromByteArray(bytes);
  assert.deepEqual(parsed.flags, { reserved: true, df: true, mf: true });
  assert.equal(parsed.fragmentOffsetBytes, 16);
  assert.deepEqual([...parsed.options], [1, 2, 3, 4]);
  assert.equal(parsed.verifyChecksum(), true);
  assert.deepEqual([...parsed.toByteArray()], [...bytes]);
});

test('IPv4 checksum verification detects tampering', () => {
  const bytes = new Ipv4Pdu({
    ttl: 64,
    protocol: 6,
    source: [10, 0, 0, 1],
    destination: [10, 0, 0, 2],
  }).toByteArray();

  assert.equal(verifyIpv4HeaderChecksum(bytes), true);
  bytes[8] = 63;
  assert.equal(verifyIpv4HeaderChecksum(bytes), false);
});

test('IPv4 appends the payload and checksum covers only the header', () => {
  const payload = new Uint8Array([0xde, 0xad, 0xbe, 0xef]);
  const pdu = new Ipv4Pdu({
    totalLength: 24,
    payload,
    source: [10, 0, 0, 1],
    destination: [10, 0, 0, 2],
  });

  const bytes = pdu.toByteArray();
  assert.equal(bytes.length, 24);
  assert.deepEqual([...bytes.slice(20)], [...payload]);
  assert.equal(pdu.verifyChecksum(), true);
  assert.equal(verifyIpv4HeaderChecksum(bytes), true);

  const parsed = Ipv4Pdu.fromByteArray(bytes);
  assert.deepEqual([...parsed.payload], [...payload]);
  assert.deepEqual([...parsed.toByteArray()], [...bytes]);

  const tamperedPayload = Uint8Array.from(bytes);
  tamperedPayload[20] = 0x00;
  assert.equal(verifyIpv4HeaderChecksum(tamperedPayload), true);
});

test('IPv4 keeps manual checksum and total-length overrides', () => {
  const pdu = new Ipv4Pdu({
    totalLength: 100,
    checksum: 0x1234,
    payload: new Uint8Array([0xde, 0xad]),
    source: [10, 0, 0, 1],
    destination: [10, 0, 0, 2],
  });

  const bytes = pdu.toByteArray();
  assert.equal(((bytes[2] ?? 0) << 8) | (bytes[3] ?? 0), 100);
  assert.equal(bytes[10], 0x12);
  assert.equal(bytes[11], 0x34);
  assert.equal(pdu.verifyChecksum(), false);
});

test('IPv4 rejects malformed input', () => {
  assert.equal(new Ipv4Pdu().toByteArray().length, IPV4_MIN_HEADER_BYTES);
  assert.throws(() => Ipv4Pdu.fromByteArray(new Uint8Array(19)));
  assert.throws(() => Ipv4Pdu.fromByteArray(new Uint8Array(20)));
});

test('IPv6 builds the exact base header and round-trips', () => {
  const pdu = new Ipv6Pdu({
    trafficClass: 0xab,
    flowLabel: 0x12345,
    payloadLength: 0x20,
    nextHeader: 17,
    hopLimit: 0x40,
    source: parseIpv6Address('2001:db8::1') ?? [],
    destination: parseIpv6Address('2001:db8::2') ?? [],
  });

  const bytes = pdu.toByteArray();
  assert.equal(bytes.length, IPV6_HEADER_BYTES);
  assert.equal(
    bytesToHexStream(bytes),
    '6A B1 23 45 00 20 11 40 20 01 0D B8 00 00 00 00 00 00 00 00 00 00 00 01 20 01 0D B8 00 00 00 00 00 00 00 00 00 00 00 02',
  );

  const parsed = Ipv6Pdu.fromByteArray(bytes);
  assert.equal(parsed.trafficClass, 0xab);
  assert.equal(parsed.flowLabel, 0x12345);
  assert.equal(parsed.payloadLength, 0x20);
  assert.equal(parsed.nextHeader, 17);
  assert.equal(parsed.hopLimit, 0x40);
  assert.deepEqual([...parsed.toByteArray()], [...bytes]);
});

test('IPv6 generic extension headers pad to 8-octet units', () => {
  assert.equal(padGenericExtensionBody(new Uint8Array(0)).length, 6);
  assert.equal(padGenericExtensionBody(new Uint8Array(6)).length, 6);
  assert.equal(padGenericExtensionBody(new Uint8Array(7)).length, 14);
  assert.equal(padGenericExtensionBody(new Uint8Array(14)).length, 14);

  const options = encodeGenericIpv6Extension(0, new Uint8Array([0x05, 0x02, 0x00, 0x00]));
  assert.equal(options.type, 0);
  assert.equal(options.bytes.length, 8);
  assert.equal(options.bytes[1], 0);
  assert.deepEqual([...options.bytes.slice(2)], [0x05, 0x02, 0x00, 0x00, 0x00, 0x00]);
});

test('IPv6 routing, fragment, AH and mobility templates encode correctly', () => {
  const routing = encodeRoutingExtension(4, 2, new Uint8Array([0x01, 0x02]));
  assert.equal(routing.type, 43);
  assert.equal(routing.bytes.length, 8);
  assert.deepEqual([...routing.bytes.slice(2)], [4, 2, 1, 2, 0, 0]);

  const fragment = encodeFragmentExtension(8, true, 0x12345678);
  assert.deepEqual([...fragment.bytes], [0, 0, 0x00, 0x09, 0x12, 0x34, 0x56, 0x78]);

  const ah = encodeAhExtension(0x01020304, 0x05060708, new Uint8Array([1, 2, 3]));
  assert.equal(ah.type, 51);
  assert.equal(ah.bytes.length, 16);
  assert.equal(ah.bytes[1], 2);
  assert.deepEqual(
    [...ah.bytes],
    [0, 2, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8, 1, 2, 3, 0],
  );

  const mobility = encodeMobilityExtension(2, 0xabcd, new Uint8Array([0xff, 0xee, 0xdd]));
  assert.equal(mobility.type, 135);
  assert.equal(mobility.bytes.length, 16);
  assert.equal(mobility.bytes[1], 1);
  assert.deepEqual([...mobility.bytes.slice(2, 6)], [2, 0, 0xab, 0xcd]);
});

test('IPv6 extension chain and payload are linked and appended', () => {
  const hop = encodeGenericIpv6Extension(0, new Uint8Array());
  const ah = encodeAhExtension(1, 2, new Uint8Array());
  const payload = new Uint8Array([0xde, 0xad]);

  const chain = applyIpv6NextHeaderChain([hop, ah], 17);
  assert.equal(chain[0]?.bytes[0], 51);
  assert.equal(chain[1]?.bytes[0], 17);

  const pdu = new Ipv6Pdu({
    nextHeader: 17,
    payloadLength: hop.bytes.length + ah.bytes.length + payload.length,
    extensions: [hop, ah],
    payload,
    source: parseIpv6Address('2001:db8::1') ?? [],
    destination: parseIpv6Address('2001:db8::2') ?? [],
  });

  const bytes = pdu.toByteArray();
  assert.equal(bytes.length, IPV6_HEADER_BYTES + 8 + 12 + 2);
  assert.equal(bytes[6], 0);
  assert.equal(bytes[40], 51);
  assert.equal(bytes[48], 17);
  assert.deepEqual([...bytes.slice(-2)], [...payload]);
  assert.equal(pdu.extensionLength, 20);
  assert.equal(pdu.computedPayloadLength, 22);

  const parsed = Ipv6Pdu.fromByteArray(bytes);
  assert.deepEqual([...parsed.toByteArray()], [...bytes]);
});

test('IPv6 extension chain validation rejects duplicate headers and caps length', () => {
  const extension = (type: number) => ({ type, bytes: new Uint8Array(8) });

  const valid = [
    extension(0),
    extension(43),
    extension(60),
    extension(60),
    extension(51),
  ];
  assert.deepEqual(validateIpv6ExtensionChain(valid), []);

  const duplicateRouting = validateIpv6ExtensionChain([
    extension(43),
    extension(44),
    extension(43),
  ]);
  assert.equal(duplicateRouting.length, 1);
  assert.equal(duplicateRouting[0]?.severity, 'error');
  assert.match(duplicateRouting[0]?.message ?? '', /Routing \(type 43\).*at most once/);

  const repeatedDestination = validateIpv6ExtensionChain([
    extension(60),
    extension(60),
    extension(60),
  ]);
  assert.equal(repeatedDestination.length, 1);
  assert.match(
    repeatedDestination[0]?.message ?? '',
    /Destination Options \(type 60\).*at most twice/,
  );

  const longChain = validateIpv6ExtensionChain(
    Array.from({ length: IPV6_EXTENSION_MAX_HEADERS - 1 }, (_, index) =>
      extension(200 + index),
    ),
  );
  assert.equal(longChain.length, 1);
  assert.match(longChain[0]?.message ?? '', /unusually long/);

  const overLimit = validateIpv6ExtensionChain(
    Array.from({ length: IPV6_EXTENSION_MAX_HEADERS + 1 }, (_, index) =>
      extension(200 + index),
    ),
  );
  assert.equal(overLimit.length, 1);
  assert.match(overLimit[0]?.message ?? '', /capped at 16 headers/);
});

test('IPv6 jumbograms add the Jumbo Payload option and set Payload Length to zero', () => {
  const payload = new Uint8Array(70000);
  const jumbo = applyJumboPayload([], 70008);

  assert.equal(jumbo.added?.type, 0);
  assert.equal(jumbo.mergedIntoIndex, null);
  assert.equal(jumbo.extensions.length, 1);

  const hop = jumbo.extensions[0];
  assert.ok(hop);
  assert.deepEqual(
    [...hop.bytes.slice(2, 8)],
    [0xc2, 0x04, 0x00, 0x01, 0x11, 0x78],
  );
  assert.equal(readJumboPayloadOption(hop.bytes.slice(2)), 70008);

  const pdu = new Ipv6Pdu({
    payloadLength: 0,
    nextHeader: 17,
    extensions: jumbo.extensions,
    payload,
    source: parseIpv6Address('2001:db8::1') ?? [],
    destination: parseIpv6Address('2001:db8::2') ?? [],
  });
  const bytes = pdu.toByteArray();

  assert.deepEqual([...bytes.slice(4, 8)], [0, 0, 0, 64]);
  assert.deepEqual([...bytes.slice(40, 48)], [17, 0, 0xc2, 0x04, 0x00, 0x01, 0x11, 0x78]);
  assert.equal(bytes.length, IPV6_HEADER_BYTES + 8 + payload.length);

  const parsed = parseIpv6ExtensionChain(bytes);
  assert.equal(parsed.extensions.length, 1);
  assert.equal(parsed.payloadOffset, IPV6_HEADER_BYTES + 8);
  assert.equal(readJumboPayloadOption(parsed.extensions[0]?.bytes.slice(2) ?? new Uint8Array()), 70008);
});

test('IPv6 jumbograms merge into an existing Hop-by-Hop header without duplicating the option', () => {
  const hop = encodeGenericIpv6Extension(0, new Uint8Array([0x01, 0x04, 0xaa, 0xbb, 0xcc, 0xdd]));
  const destination = encodeGenericIpv6Extension(60, new Uint8Array());

  const merged = applyJumboPayload([hop, destination], 70000);
  assert.equal(merged.added, null);
  assert.equal(merged.mergedIntoIndex, 0);
  assert.deepEqual(
    [...(merged.extensions[0]?.bytes.slice(2, 8) ?? [])],
    [0x01, 0x04, 0xaa, 0xbb, 0xcc, 0xdd],
  );
  assert.equal(readJumboPayloadOption(merged.extensions[0]?.bytes.slice(2) ?? new Uint8Array()), 70000);

  const replaced = applyJumboPayload(merged.extensions, 70001);
  const options = replaced.extensions[0]?.bytes.slice(2) ?? new Uint8Array();
  assert.equal(readJumboPayloadOption(options), 70001);
  assert.deepEqual([...stripJumboPayloadOption(options).slice(0, 6)], [0x01, 0x04, 0xaa, 0xbb, 0xcc, 0xdd]);

  assert.equal(encodeJumboPayloadOption(0x01020304).length, 6);
});

test('IPv6 import walks the extension chain and preserves payload bytes', () => {
  const hop = encodeGenericIpv6Extension(0, new Uint8Array([0x01, 0x04]));
  const routing = encodeRoutingExtension(4, 1, new Uint8Array([0, 0, 0, 0]));
  const fragment = encodeFragmentExtension(8, true, 0x01020304);
  const ah = encodeAhExtension(1, 2, new Uint8Array([1, 2, 3, 4]));
  const destination = encodeGenericIpv6Extension(60, new Uint8Array());
  const payload = new Uint8Array([0xde, 0xad, 0xbe, 0xef]);
  const extensions = [hop, routing, fragment, ah, destination, destination];

  const pdu = new Ipv6Pdu({
    nextHeader: 17,
    payloadLength: extensions.reduce((sum, extension) => sum + extension.bytes.length, 0) + payload.length,
    extensions,
    payload,
    source: parseIpv6Address('2001:db8::1') ?? [],
    destination: parseIpv6Address('2001:db8::2') ?? [],
  });
  const bytes = pdu.toByteArray();
  const parsed = parseIpv6ExtensionChain(bytes);

  assert.deepEqual(
    parsed.extensions.map((extension) => extension.type),
    [0, 43, 44, 51, 60, 60],
  );
  assert.equal(parsed.finalNextHeader, 17);
  assert.equal(parsed.payloadOffset, bytes.length - payload.length);
  assert.deepEqual([...bytes.slice(parsed.payloadOffset)], [...payload]);

  const rebuilt = new Ipv6Pdu({
    trafficClass: pdu.trafficClass,
    flowLabel: pdu.flowLabel,
    payloadLength: pdu.payloadLength,
    nextHeader: parsed.finalNextHeader,
    hopLimit: pdu.hopLimit,
    source: pdu.source,
    destination: pdu.destination,
    extensions: parsed.extensions,
    payload: bytes.slice(parsed.payloadOffset),
  });
  assert.deepEqual([...rebuilt.toByteArray()], [...bytes]);

  assert.throws(
    () => parseIpv6ExtensionChain(bytes.slice(0, IPV6_HEADER_BYTES + 4)),
    /truncated/,
  );
});

test('IPv6 parsing accepts compression and rejects malformed addresses', () => {
  assert.deepEqual(parseIpv6Address('::'), [0, 0, 0, 0, 0, 0, 0, 0]);
  assert.deepEqual(parseIpv6Address('::1'), [0, 0, 0, 0, 0, 0, 0, 1]);
  assert.deepEqual(parseIpv6Address('1::'), [1, 0, 0, 0, 0, 0, 0, 0]);
  assert.deepEqual(parseIpv6Address('1:2:3:4:5:6:7:8'), [1, 2, 3, 4, 5, 6, 7, 8]);
  assert.equal(
    formatIpv6Address(parseIpv6Address('2001:db8::1') ?? []),
    '2001:0db8:0000:0000:0000:0000:0000:0001',
  );

  for (const invalid of [
    '',
    '2001:db8:::1',
    '1:2:3:4:5:6:7',
    '1:2:3:4:5:6:7:8:9',
    '::1:2:3:4:5:6:7:8',
    'gggg::',
    '2001:db8::1%eth0',
  ]) {
    assert.equal(parseIpv6Address(invalid), null, invalid);
  }
});

test('IPv4 and IPv6 formatting helpers normalize their inputs', () => {
  assert.equal(formatIpv4Address([192, 168, 0, 1]), '192.168.0.1');
  assert.equal(formatIpv6Address([0x2001, 0xdb8, 0, 0, 0, 0, 0, 1]), '2001:0db8:0000:0000:0000:0000:0000:0001');
  assert.deepEqual(parseHexBytes('0x01, 02 0a', 3), { bytes: new Uint8Array([1, 2, 10]), error: null });
  assert.deepEqual(parseHexBytes('de ad be ef'), {
    bytes: new Uint8Array([0xde, 0xad, 0xbe, 0xef]),
    error: null,
  });
  assert.equal(parseHexByte('ff'), 255);
  assert.equal(parseHexByte('0'), 0);
  assert.equal(parseHexByte(''), null);
  assert.equal(parseHexByte('100'), null);
});

test('field validation reports range and step errors', () => {
  assert.equal(validateIntegerText('', { min: 0, max: 255, label: 'TTL' }), 'TTL is required.');
  assert.equal(
    validateIntegerText('256', { min: 0, max: 255, label: 'TTL' }),
    'TTL must be between 0 and 255.',
  );
  assert.equal(
    validateIntegerText('9', { min: 0, max: 64, multipleOf: 8, label: 'Offset' }),
    'Offset must be a multiple of 8.',
  );
  assert.equal(validateIpv4OctetGroup(['192', '168', '0', '1'], 'Source'), null);
  assert.equal(
    validateIpv4OctetGroup(['192', '168', '0', '256'], 'Source'),
    'Source: octet 4 must be between 0 and 255.',
  );
});

test('hex utilities render stream, dump and Java array', () => {
  const bytes = new Uint8Array([0x45, 0x00, 0x00, 0x31, 0x41, 0x42]);
  assert.equal(bytesToHexStream(bytes), '45 00 00 31 41 42');
  assert.match(bytesToHexDump(bytes), /^00000000 {2}45 00 00 31 41 42 +\|E\.\.1AB\|$/);
  assert.equal(
    bytesToJavaArrayString(new Uint8Array([0x45, 0x00])),
    'byte[] pdu = {\n    (byte) 0x45, (byte) 0x00\n};',
  );
  assert.equal(bytesToJavaArrayString(new Uint8Array(0)), 'byte[] pdu = {};');
});

test('PDU gallery cases are unique, complete and parse with their IP version', () => {
  assert.ok(PDU_GALLERY_CASES.length >= 20);

  const ids = new Set<string>();
  for (const pduCase of PDU_GALLERY_CASES) {
    assert.equal(ids.has(pduCase.id), false, `duplicate gallery id ${pduCase.id}`);
    ids.add(pduCase.id);

    assert.ok(pduCase.name.length > 0, pduCase.id);
    assert.ok(pduCase.summary.length > 0, pduCase.id);
    assert.ok(pduCase.description.length > 0, pduCase.id);
    assert.ok(pduCase.highlights.length > 0, pduCase.id);
    assert.ok(pduCase.bytes.length >= IPV4_MIN_HEADER_BYTES, pduCase.id);

    const version = (pduCase.bytes[0] ?? 0) >>> 4;
    if (pduCase.family === 'ipv4') {
      assert.equal(version, 4, pduCase.id);
      assert.doesNotThrow(() => Ipv4Pdu.fromByteArray(pduCase.bytes), pduCase.id);
    } else {
      assert.equal(version, 6, pduCase.id);
      assert.doesNotThrow(() => Ipv6Pdu.fromByteArray(pduCase.bytes), pduCase.id);
      assert.doesNotThrow(() => parseIpv6ExtensionChain(pduCase.bytes), pduCase.id);
    }
  }
});

test('PDU gallery documents RFC 894 or RFC 2464 Ethernet framing for every case', () => {
  const ipv4Cases = PDU_GALLERY_CASES.filter((pduCase) => pduCase.family === 'ipv4');
  const ipv6Cases = PDU_GALLERY_CASES.filter((pduCase) => pduCase.family === 'ipv6');

  assert.equal(ipv4Cases.length, 8);
  assert.equal(ipv6Cases.length, 18);

  for (const pduCase of PDU_GALLERY_CASES) {
    const info = getPduGalleryEthernetInfo(pduCase);
    const expectedPadding = Math.max(
      0,
      ETHERNET_MIN_DATA_FIELD_BYTES - pduCase.bytes.length,
    );

    assert.equal(info.minimumDataBytes, ETHERNET_MIN_DATA_FIELD_BYTES, pduCase.id);
    assert.equal(info.paddingBytes, expectedPadding, pduCase.id);
    assert.ok(info.note.length > 40, pduCase.id);

    if (pduCase.family === 'ipv4') {
      assert.equal(info.rfc, 'RFC 894', pduCase.id);
      assert.equal(info.etherType, 0x0800, pduCase.id);
      assert.equal(info.etherTypeLabel, '0x0800', pduCase.id);
      assert.match(info.note, /RFC 894/, pduCase.id);
    } else {
      assert.equal(info.rfc, 'RFC 2464', pduCase.id);
      assert.equal(info.etherType, 0x86dd, pduCase.id);
      assert.equal(info.etherTypeLabel, '0x86DD', pduCase.id);
      assert.match(info.note, /RFC 894 applies to IPv4 only/, pduCase.id);
      assert.match(info.note, /RFC 2464/, pduCase.id);
    }
  }
});

test('PDU gallery includes an IPv4 case padded to the 46-octet Ethernet minimum', () => {
  const padded = PDU_GALLERY_CASES.find(
    (pduCase) => pduCase.id === 'ipv4-ethernet-padding',
  );
  assert.ok(padded);
  assert.equal(padded.family, 'ipv4');
  assert.equal(padded.invalidByDesign, undefined);
  assert.equal(padded.bytes.length, IPV4_MIN_HEADER_BYTES);
  assert.equal(padded.linkPadding?.length, 26);
  assert.ok(padded.linkPadding?.every((byte) => byte === 0));

  const info = getPduGalleryEthernetInfo(padded);
  assert.equal(info.rfc, 'RFC 894');
  assert.equal(info.paddingBytes, 26);
  assert.equal(info.shownPaddingBytes, 26);
  assert.equal(info.dataField.length, ETHERNET_MIN_DATA_FIELD_BYTES);
  assert.deepEqual([...info.dataField.slice(0, IPV4_MIN_HEADER_BYTES)], [...padded.bytes]);
  assert.ok(info.dataField.slice(IPV4_MIN_HEADER_BYTES).every((byte) => byte === 0));
  assert.match(info.note, /26 zero octets/);

  const parsed = Ipv4Pdu.fromByteArray(padded.bytes);
  assert.equal(parsed.totalLength, 20);
  assert.equal(parsed.payload.length, 0);
  assert.equal(verifyIpv4HeaderChecksum(padded.bytes), true);
  assert.deepEqual([...padded.bytes.slice(2, 4)], [0x00, 0x14]);
});

test('PDU gallery includes a padded synthetic IPv6 No Next Header case', () => {
  const padded = PDU_GALLERY_CASES.find(
    (pduCase) => pduCase.id === 'ipv6-ethernet-padding',
  );
  assert.ok(padded);
  assert.equal(padded.family, 'ipv6');
  assert.equal(padded.invalidByDesign, undefined);
  assert.equal(padded.bytes.length, IPV6_HEADER_BYTES);
  assert.equal(padded.linkPadding?.length, 6);
  assert.ok(padded.linkPadding?.every((byte) => byte === 0));

  const info = getPduGalleryEthernetInfo(padded);
  assert.equal(info.rfc, 'RFC 2464');
  assert.equal(info.etherType, 0x86dd);
  assert.equal(info.paddingBytes, 6);
  assert.equal(info.shownPaddingBytes, 6);
  assert.equal(info.dataField.length, ETHERNET_MIN_DATA_FIELD_BYTES);
  assert.deepEqual([...info.dataField.slice(0, IPV6_HEADER_BYTES)], [...padded.bytes]);
  assert.ok(info.dataField.slice(IPV6_HEADER_BYTES).every((byte) => byte === 0));
  assert.match(info.note, /Next Header 59/);
  assert.match(info.note, /synthetic/);
  assert.match(info.note, /padding, not IPv6 payload/);

  const parsed = Ipv6Pdu.fromByteArray(padded.bytes);
  assert.equal(parsed.nextHeader, 59);
  assert.equal(parsed.payloadLength, 0);
  assert.equal(parsed.payload.length, 0);
  const chain = parseIpv6ExtensionChain(padded.bytes);
  assert.deepEqual(chain.extensions, []);
  assert.equal(chain.finalNextHeader, 59);
  assert.equal(chain.payloadOffset, 40);
});

test('PDU gallery jumbogram cases carry RFC 2675 framing', () => {
  const jumbo = PDU_GALLERY_CASES.find((pduCase) => pduCase.id === 'ipv6-jumbogram');
  assert.ok(jumbo);
  assert.equal(jumbo.bytes.length, IPV6_HEADER_BYTES + 8 + 70_000);
  assert.deepEqual([...jumbo.bytes.slice(4, 8)], [0, 0, 0, 64]);
  assert.equal(readJumboPayloadOption(jumbo.bytes.slice(42, 48)), 70_008);

  const merged = PDU_GALLERY_CASES.find(
    (pduCase) => pduCase.id === 'ipv6-jumbogram-merged',
  );
  assert.ok(merged);
  assert.equal(merged.bytes[41], 1);
  assert.equal(readJumboPayloadOption(merged.bytes.slice(48, 54)), 70_016);

  const conflicting = PDU_GALLERY_CASES.find(
    (pduCase) => pduCase.id === 'ipv6-jumbogram-fragment',
  );
  assert.ok(conflicting);
  assert.equal(conflicting.invalidByDesign, true);
  assert.deepEqual(
    parseIpv6ExtensionChain(conflicting.bytes).extensions.map((extension) => extension.type),
    [0, 44],
  );
});

function createMemoryStorage(): SavedPduStorage & { values: Map<string, string> } {
  const values = new Map<string, string>();
  return {
    values,
    getItem: (key) => values.get(key) ?? null,
    setItem: (key, value) => {
      values.set(key, value);
    },
  };
}

test('saved PDUs round-trip compact hex, name, flavor and timestamps', () => {
  const bytes = PDU_GALLERY_CASES[0]?.bytes;
  assert.ok(bytes);

  const created = createSavedPdu(
    {
      name: '  Minimal IPv4  ',
      flavor: '  Baseline PDU for tests  ',
      family: 'ipv4',
      bytes,
    },
    new Date('2026-01-02T03:04:05.000Z'),
  );

  assert.equal(created.name, 'Minimal IPv4');
  assert.equal(created.flavor, 'Baseline PDU for tests');
  assert.equal(created.createdAt, '2026-01-02T03:04:05.000Z');
  assert.equal(created.updatedAt, created.createdAt);
  assert.equal(created.bytesHex, bytesToSavedHex(bytes));
  assert.deepEqual([...(savedPduToBytes(created) ?? [])], [...bytes]);

  const updated = updateSavedPdu(
    created,
    {
      name: 'Renamed IPv4',
      flavor: '',
      family: 'ipv4',
      bytes,
    },
    new Date('2026-01-03T04:05:06.000Z'),
  );

  assert.equal(updated.id, created.id);
  assert.equal(updated.createdAt, created.createdAt);
  assert.equal(updated.updatedAt, '2026-01-03T04:05:06.000Z');
  assert.equal(updated.name, 'Renamed IPv4');
  assert.equal(updated.flavor, '');
});

test('saved PDU storage drops damaged entries and keeps valid ones', () => {
  const valid = createSavedPdu({
    name: 'Valid IPv4',
    flavor: 'Kept',
    family: 'ipv4',
    bytes: PDU_GALLERY_CASES[0]?.bytes ?? new Uint8Array([0x45]),
  });

  const raw = JSON.stringify({
    version: 1,
    pdus: [
      valid,
      { ...valid, id: 'wrong-family', family: 'ipv6' },
      { ...valid, id: 'bad-hex', bytesHex: 'not hex' },
      { ...valid, id: 'no-name', name: '   ' },
    ],
  });

  const parsed = parseSavedPduStorage(raw);
  assert.equal(parsed.pdus.length, 1);
  assert.equal(parsed.pdus[0]?.id, valid.id);
  assert.equal(parsed.error, 'Ignored 3 damaged saved PDU entries.');

  assert.equal(parseSavedPduStorage('{').pdus.length, 0);
  assert.match(parseSavedPduStorage('{').error ?? '', /not valid JSON/);
  assert.match(parseSavedPduStorage('[]').error ?? '', /unexpected shape/);
});

test('saved PDU storage loads, writes and reports write failures', () => {
  const storage = createMemoryStorage();
  assert.deepEqual(loadSavedPdus(storage), { pdus: [], error: null });

  const saved = createSavedPdu({
    name: 'Persisted IPv4',
    flavor: 'Survives a reload',
    family: 'ipv4',
    bytes: PDU_GALLERY_CASES[0]?.bytes ?? new Uint8Array([0x45]),
  });

  assert.deepEqual(persistSavedPdus([saved], storage), { ok: true });
  const loaded = loadSavedPdus(storage);
  assert.equal(loaded.error, null);
  assert.equal(loaded.pdus.length, 1);
  assert.equal(loaded.pdus[0]?.id, saved.id);
  assert.equal(
    serializeSavedPdus(loaded.pdus),
    storage.values.get(SAVED_PDU_STORAGE_KEY),
  );

  const failing: SavedPduStorage = {
    getItem: () => null,
    setItem: () => {
      throw new Error('quota exceeded');
    },
  };
  const failure = persistSavedPdus([saved], failing);
  assert.equal(failure.ok, false);
  assert.match(failure.ok ? '' : failure.message, /could not be written/);
});
