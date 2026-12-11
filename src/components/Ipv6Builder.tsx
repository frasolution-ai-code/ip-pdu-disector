import { useRef, useState } from 'react';
import { AutoToggle, Field, NumberField } from './Field';
import { HexPreview } from './HexPreview';
import { Ipv6Pdu, IPV6_HEADER_BYTES, type Ipv6PduFields } from '../core/ipv6';
import {
  applyIpv6NextHeaderChain,
  concatenateIpv6Extensions,
  encodeAhExtension,
  encodeFragmentExtension,
  encodeGenericIpv6Extension,
  encodeMobilityExtension,
  encodeRoutingExtension,
  fixedExtensionType,
  IPV6_EXTENSION_KINDS,
  IPV6_EXTENSION_MAX_HEADERS,
  parseIpv6ExtensionChain,
  validateIpv6ExtensionChain,
  type EncodedIpv6Extension,
  type Ipv6ExtensionKind,
} from '../core/ipv6Extensions';
import {
  formatIpv6Address,
  normalizeIpv6Hextets,
  parseHexBytes,
  parseIntegerText,
  parseIpv6Address,
  toClampedInteger,
  validateIntegerText,
  validateIpv6Address,
  type Ipv6Hextets,
} from '../core/fields';
import { bytesToHexStream } from '../core/hex';
import { IPV6_NEXT_HEADERS } from '../core/protocols';

type AddressField = 'source' | 'destination';

interface ExtensionEntry {
  id: number;
  kind: Ipv6ExtensionKind;
  data: string;
  routingType: string;
  segmentsLeft: string;
  fragmentOffset: string;
  moreFragments: boolean;
  identification: string;
  spi: string;
  sequence: string;
  icv: string;
  mobilityType: string;
  mobilityChecksum: string;
  customType: string;
}

interface Ipv6FormState {
  trafficClass: string;
  flowLabel: string;
  payloadLength: string;
  payloadLengthAuto: boolean;
  nextHeaderChoice: string;
  nextHeaderCustom: string;
  hopLimit: string;
  source: string;
  destination: string;
  payload: string;
  extensions: ExtensionEntry[];
}

const INITIAL_STATE: Ipv6FormState = {
  trafficClass: '0',
  flowLabel: '0',
  payloadLength: '0',
  payloadLengthAuto: true,
  nextHeaderChoice: '6',
  nextHeaderCustom: '6',
  hopLimit: '64',
  source: '2001:db8::1',
  destination: '2001:db8::2',
  payload: '',
  extensions: [],
};

const ZERO_ADDRESS: Ipv6Hextets = [0, 0, 0, 0, 0, 0, 0, 0];
const MAX_GENERIC_BODY = 2046;
const MAX_ROUTING_DATA = 2044;
const MAX_MOBILITY_DATA = 2042;
const MAX_AH_ICV = 1016;

function extensionKey(id: number, field: string): string {
  return `ext-${id}-${field}`;
}

function createExtension(id: number, kind: Ipv6ExtensionKind): ExtensionEntry {
  return {
    id,
    kind,
    data: '',
    routingType: '4',
    segmentsLeft: '0',
    fragmentOffset: '0',
    moreFragments: false,
    identification: '0',
    spi: '0',
    sequence: '0',
    icv: '',
    mobilityType: '0',
    mobilityChecksum: '0',
    customType: '253',
  };
}

function extensionKindForType(type: number): Ipv6ExtensionKind {
  switch (type) {
    case 0:
      return 'hopByHop';
    case 43:
      return 'routing';
    case 44:
      return 'fragment';
    case 51:
      return 'ah';
    case 60:
      return 'destination';
    case 135:
      return 'mobility';
    case 139:
      return 'hip';
    case 140:
      return 'shim6';
    default:
      return 'custom';
  }
}

function readUint32(bytes: Uint8Array, offset: number): number {
  return (
    (((bytes[offset] ?? 0) << 24) >>> 0) +
    ((bytes[offset + 1] ?? 0) << 16) +
    ((bytes[offset + 2] ?? 0) << 8) +
    (bytes[offset + 3] ?? 0)
  );
}

function extensionEntryFromBytes(id: number, extension: EncodedIpv6Extension): ExtensionEntry {
  const kind = extensionKindForType(extension.type);
  const entry = createExtension(id, kind);
  const bytes = extension.bytes;
  entry.customType = String(extension.type);

  switch (kind) {
    case 'hopByHop':
    case 'destination':
    case 'hip':
    case 'shim6':
    case 'custom':
      entry.data = bytesToHexStream(bytes.slice(2));
      break;
    case 'routing':
      entry.routingType = String(bytes[2] ?? 0);
      entry.segmentsLeft = String(bytes[3] ?? 0);
      entry.data = bytesToHexStream(bytes.slice(4));
      break;
    case 'fragment': {
      const offsetWord = ((bytes[2] ?? 0) << 8) | (bytes[3] ?? 0);
      entry.fragmentOffset = String(((offsetWord >>> 3) & 0x1fff) * 8);
      entry.moreFragments = (offsetWord & 1) !== 0;
      entry.identification = String(readUint32(bytes, 4));
      break;
    }
    case 'ah':
      entry.spi = String(readUint32(bytes, 4));
      entry.sequence = String(readUint32(bytes, 8));
      entry.icv = bytesToHexStream(bytes.slice(12));
      break;
    case 'mobility':
      entry.mobilityType = String(bytes[2] ?? 0);
      entry.mobilityChecksum = String(((bytes[4] ?? 0) << 8) | (bytes[5] ?? 0));
      entry.data = bytesToHexStream(bytes.slice(6));
      break;
  }

  return entry;
}

export interface Ipv6BuilderProps {
  /** When provided, the builder starts from this PDU instead of its defaults. */
  initialBytes?: Uint8Array;
}

/**
 * Convert an existing IPv6 packet into editable form state. Extension headers
 * are parsed into their matching template entries and Payload Length is kept
 * manual so the imported header bytes are preserved exactly.
 */
function createIpv6FormState(bytes: Uint8Array): Ipv6FormState {
  const pdu = Ipv6Pdu.fromByteArray(bytes);
  const chain = parseIpv6ExtensionChain(bytes);
  const knownNextHeader = IPV6_NEXT_HEADERS.some(
    (option) => option.value !== 'custom' && Number(option.value) === chain.finalNextHeader,
  );

  return {
    trafficClass: String(pdu.trafficClass),
    flowLabel: String(pdu.flowLabel),
    payloadLength: String(pdu.payloadLength),
    payloadLengthAuto: false,
    nextHeaderChoice: knownNextHeader ? String(chain.finalNextHeader) : 'custom',
    nextHeaderCustom: String(chain.finalNextHeader),
    hopLimit: String(pdu.hopLimit),
    source: formatIpv6Address(pdu.source),
    destination: formatIpv6Address(pdu.destination),
    payload: bytesToHexStream(bytes.slice(chain.payloadOffset)),
    extensions: chain.extensions.map((extension, index) =>
      extensionEntryFromBytes(index + 1, extension),
    ),
  };
}

function extensionTitle(kind: Ipv6ExtensionKind): string {
  const option = IPV6_EXTENSION_KINDS.find((candidate) => candidate.value === kind);
  return option === undefined ? kind : option.label.replace(/^\d+ - /, '');
}

function dataLabel(kind: Ipv6ExtensionKind): string {
  switch (kind) {
    case 'hopByHop':
    case 'destination':
      return 'Options (hex)';
    case 'routing':
      return 'Type-specific data (hex)';
    case 'ah':
      return 'ICV (hex)';
    case 'mobility':
      return 'Mobility data (hex)';
    default:
      return 'Body (hex)';
  }
}

interface BuiltExtension {
  entry: ExtensionEntry;
  encoded: EncodedIpv6Extension;
  errors: Record<string, string | null>;
}

function buildExtension(entry: ExtensionEntry): BuiltExtension {
  const errors: Record<string, string | null> = {};
  let encoded: EncodedIpv6Extension;

  const parsedHex = (raw: string, label: string, maximum?: number) => {
    const parsed = parseHexBytes(raw, undefined, label);
    if (parsed.error !== null) {
      return { bytes: parsed.bytes, error: parsed.error };
    }
    if (maximum !== undefined && parsed.bytes.length > maximum) {
      return {
        bytes: parsed.bytes.subarray(0, maximum),
        error: `${label}: maximum ${maximum} bytes; extra bytes are omitted from the preview.`,
      };
    }
    return { bytes: parsed.bytes, error: null };
  };

  switch (entry.kind) {
    case 'hopByHop':
    case 'destination':
    case 'hip':
    case 'shim6': {
      const label = entry.kind === 'hopByHop' || entry.kind === 'destination' ? 'Options' : 'Body';
      const parsed = parsedHex(entry.data, label, MAX_GENERIC_BODY);
      errors.data = parsed.error;
      encoded = encodeGenericIpv6Extension(
        fixedExtensionType(entry.kind) ?? 0,
        parsed.bytes,
      );
      break;
    }
    case 'custom': {
      const parsed = parsedHex(entry.data, 'Body', MAX_GENERIC_BODY);
      errors.data = parsed.error;
      errors.customType = validateIntegerText(entry.customType, {
        min: 0,
        max: 255,
        label: 'Extension type',
      });
      encoded = encodeGenericIpv6Extension(
        toClampedInteger(entry.customType, 0, 255, 253),
        parsed.bytes,
      );
      break;
    }
    case 'routing': {
      const parsed = parsedHex(entry.data, 'Type-specific data', MAX_ROUTING_DATA);
      errors.data = parsed.error;
      errors.routingType = validateIntegerText(entry.routingType, {
        min: 0,
        max: 255,
        label: 'Routing type',
      });
      errors.segmentsLeft = validateIntegerText(entry.segmentsLeft, {
        min: 0,
        max: 255,
        label: 'Segments left',
      });
      encoded = encodeRoutingExtension(
        toClampedInteger(entry.routingType, 0, 255, 4),
        toClampedInteger(entry.segmentsLeft, 0, 255, 0),
        parsed.bytes,
      );
      break;
    }
    case 'fragment': {
      errors.fragmentOffset = validateIntegerText(entry.fragmentOffset, {
        min: 0,
        max: 0x1fff * 8,
        multipleOf: 8,
        label: 'Fragment offset',
      });
      errors.identification = validateIntegerText(entry.identification, {
        min: 0,
        max: 0xffffffff,
        label: 'Identification',
      });
      encoded = encodeFragmentExtension(
        toClampedInteger(entry.fragmentOffset, 0, 0x1fff * 8, 0),
        entry.moreFragments,
        toClampedInteger(entry.identification, 0, 0xffffffff, 0),
      );
      break;
    }
    case 'ah': {
      const parsed = parsedHex(entry.icv, 'ICV', MAX_AH_ICV);
      errors.icv = parsed.error;
      errors.spi = validateIntegerText(entry.spi, {
        min: 0,
        max: 0xffffffff,
        label: 'SPI',
      });
      errors.sequence = validateIntegerText(entry.sequence, {
        min: 0,
        max: 0xffffffff,
        label: 'Sequence',
      });
      encoded = encodeAhExtension(
        toClampedInteger(entry.spi, 0, 0xffffffff, 0),
        toClampedInteger(entry.sequence, 0, 0xffffffff, 0),
        parsed.bytes,
      );
      break;
    }
    case 'mobility': {
      const parsed = parsedHex(entry.data, 'Mobility data', MAX_MOBILITY_DATA);
      errors.data = parsed.error;
      errors.mobilityType = validateIntegerText(entry.mobilityType, {
        min: 0,
        max: 255,
        label: 'Mobility type',
      });
      errors.mobilityChecksum = validateIntegerText(entry.mobilityChecksum, {
        min: 0,
        max: 0xffff,
        label: 'Checksum',
      });
      encoded = encodeMobilityExtension(
        toClampedInteger(entry.mobilityType, 0, 255, 0),
        toClampedInteger(entry.mobilityChecksum, 0, 0xffff, 0),
        parsed.bytes,
      );
      break;
    }
  }

  return { entry, encoded, errors };
}

function extensionHelp(kind: Ipv6ExtensionKind): string {
  switch (kind) {
    case 'hopByHop':
      return 'Options are raw TLV bytes. The header is padded to an 8-octet boundary with zero bytes (Pad1).';
    case 'destination':
      return 'Options are raw TLV bytes. The header is padded to an 8-octet boundary with zero bytes (Pad1).';
    case 'routing':
      return 'Routing Type + Segments Left + raw type-specific data. Type 4 (SRH) data starts with Last Entry, Flags and Tag, followed by the segment list.';
    case 'fragment':
      return 'Fixed 8-byte header. Offset is entered in bytes and must be a multiple of 8; M sets the more-fragments bit.';
    case 'ah':
      return 'SPI and Sequence are 32-bit values. Payload Len is computed in 4-octet units; ICV is zero-padded to a 4-byte boundary.';
    case 'mobility':
      return 'Mobility type + checksum + raw type-specific data. The header is padded to an 8-octet boundary. The checksum is manual.';
    case 'hip':
      return 'Raw HIP header body after Next Header and Hdr Ext Len. Length is padded to an 8-octet boundary.';
    case 'shim6':
      return 'Raw Shim6 header body after Next Header and Hdr Ext Len. Length is padded to an 8-octet boundary.';
    case 'custom':
      return 'Experimental extension header: pick any IANA Next Header type and provide raw body bytes. Next Header and Hdr Ext Len are generated automatically.';
  }
}

export function Ipv6Builder({ initialBytes }: Ipv6BuilderProps = {}) {
  const [form, setForm] = useState<Ipv6FormState>(() =>
    initialBytes === undefined ? INITIAL_STATE : createIpv6FormState(initialBytes),
  );
  const [blurred, setBlurred] = useState<Record<string, boolean>>({});
  const [extensionTemplate, setExtensionTemplate] = useState<Ipv6ExtensionKind>('hopByHop');
  const nextExtensionId = useRef(form.extensions.length + 1);

  function markChanged(key: string) {
    setBlurred((previous) => {
      if (!previous[key]) {
        return previous;
      }
      const next = { ...previous };
      delete next[key];
      return next;
    });
  }

  function markBlurred(key: string) {
    setBlurred((previous) => (previous[key] ? previous : { ...previous, [key]: true }));
  }

  function setField<K extends keyof Ipv6FormState>(key: K, value: Ipv6FormState[K]) {
    setForm((previous) => ({ ...previous, [key]: value }));
    markChanged(String(key));
  }

  function handleAddressBlur(key: AddressField) {
    setForm((previous) => {
      const parsed = parseIpv6Address(previous[key]);
      if (parsed === null) {
        return previous;
      }
      return { ...previous, [key]: formatIpv6Address(parsed) };
    });
    markBlurred(key);
  }

  function handleNextHeaderChoice(value: string) {
    setForm((previous) => ({
      ...previous,
      nextHeaderChoice: value,
      nextHeaderCustom: value === 'custom' ? previous.nextHeaderChoice : value,
    }));
    markChanged('nextHeader');
  }

  function setExtensionField<K extends keyof ExtensionEntry>(
    id: number,
    field: K,
    value: ExtensionEntry[K],
  ) {
    setForm((previous) => ({
      ...previous,
      extensions: previous.extensions.map((entry) =>
        entry.id === id ? { ...entry, [field]: value } : entry,
      ),
    }));
    markChanged(extensionKey(id, String(field)));
  }

  function addExtension() {
    if (form.extensions.length >= IPV6_EXTENSION_MAX_HEADERS) {
      return;
    }
    const id = nextExtensionId.current;
    nextExtensionId.current += 1;
    setForm((previous) => {
      if (previous.extensions.length >= IPV6_EXTENSION_MAX_HEADERS) {
        return previous;
      }
      return {
        ...previous,
        extensions: [...previous.extensions, createExtension(id, extensionTemplate)],
      };
    });
  }

  function removeExtension(id: number) {
    setForm((previous) => ({
      ...previous,
      extensions: previous.extensions.filter((entry) => entry.id !== id),
    }));
  }

  function moveExtension(index: number, delta: number) {
    setForm((previous) => {
      const target = index + delta;
      if (target < 0 || target >= previous.extensions.length) {
        return previous;
      }
      const extensions = [...previous.extensions];
      const [entry] = extensions.splice(index, 1);
      if (entry === undefined) {
        return previous;
      }
      extensions.splice(target, 0, entry);
      return { ...previous, extensions };
    });
  }

  const builtExtensions = form.extensions.map(buildExtension);
  const encodedExtensions = builtExtensions.map((built) => built.encoded);
  const extensionBytes = concatenateIpv6Extensions(
    applyIpv6NextHeaderChain(encodedExtensions, 0),
  );
  const extensionLength = extensionBytes.length;
  const chainIssues = validateIpv6ExtensionChain(encodedExtensions);
  const chainErrors = chainIssues
    .filter((issue) => issue.severity === 'error')
    .map((issue) => issue.message);

  const payloadParsed = parseHexBytes(form.payload, undefined, 'Payload');
  const payloadBytes = payloadParsed.bytes;
  const computedPayloadLength = extensionLength + payloadBytes.length;

  const payloadLengthFieldValue = form.payloadLengthAuto
    ? String(computedPayloadLength)
    : form.payloadLength;
  const payloadLengthError = form.payloadLengthAuto
    ? computedPayloadLength > 0xffff
      ? `Extension headers + payload are ${computedPayloadLength} bytes; the field can hold at most 65535.`
      : null
    : validateIntegerText(form.payloadLength, {
        min: 0,
        max: 0xffff,
        label: 'Payload length',
      });

  const manualPayloadLength = parseIntegerText(form.payloadLength);
  const payloadLengthWarning =
    !form.payloadLengthAuto &&
    manualPayloadLength !== null &&
    manualPayloadLength <= 0xffff &&
    manualPayloadLength !== computedPayloadLength
      ? `Payload length field is ${manualPayloadLength}, but the built payload is ${computedPayloadLength} bytes (${extensionLength}-byte extension chain + ${payloadBytes.length}-byte payload). The field keeps your value.`
      : null;

  const finalNextHeader =
    form.nextHeaderChoice === 'custom'
      ? toClampedInteger(form.nextHeaderCustom, 0, 255, 0)
      : Number(form.nextHeaderChoice);

  const errors = {
    trafficClass: validateIntegerText(form.trafficClass, {
      min: 0,
      max: 255,
      label: 'Traffic class',
    }),
    flowLabel: validateIntegerText(form.flowLabel, {
      min: 0,
      max: 0xfffff,
      label: 'Flow label',
    }),
    payloadLength: payloadLengthError,
    nextHeader:
      form.nextHeaderChoice === 'custom'
        ? validateIntegerText(form.nextHeaderCustom, {
            min: 0,
            max: 255,
            label: 'Next header',
          })
        : null,
    hopLimit: validateIntegerText(form.hopLimit, { min: 0, max: 255, label: 'Hop limit' }),
    source: validateIpv6Address(form.source, 'Source address'),
    destination: validateIpv6Address(form.destination, 'Destination address'),
    payload: payloadParsed.error,
  };

  const sourceHextets = parseIpv6Address(form.source) ?? ZERO_ADDRESS;
  const destinationHextets = parseIpv6Address(form.destination) ?? ZERO_ADDRESS;

  const pduFields: Ipv6PduFields = {
    trafficClass: toClampedInteger(form.trafficClass, 0, 255, 0),
    flowLabel: toClampedInteger(form.flowLabel, 0, 0xfffff, 0),
    payloadLength: form.payloadLengthAuto
      ? Math.min(computedPayloadLength, 0xffff)
      : toClampedInteger(form.payloadLength, 0, 0xffff, computedPayloadLength),
    nextHeader: finalNextHeader,
    hopLimit: toClampedInteger(form.hopLimit, 0, 255, 64),
    source: normalizeIpv6Hextets(sourceHextets),
    destination: normalizeIpv6Hextets(destinationHextets),
    extensions: encodedExtensions,
    payload: payloadBytes,
  };

  const pdu = new Ipv6Pdu(pduFields);
  const bytes = pdu.toByteArray();
  const extensionErrors = builtExtensions.some((built) =>
    Object.values(built.errors).some((error) => error !== null),
  );
  const hasErrors =
    extensionErrors || Object.values(errors).some((error) => error !== null);

  const warnings: string[] = [];
  if (payloadLengthWarning !== null) {
    warnings.push(payloadLengthWarning);
  }
  if (
    form.extensions.some((entry) => entry.kind === 'hopByHop') &&
    form.extensions[0]?.kind !== 'hopByHop'
  ) {
    warnings.push(
      'Hop-by-Hop Options should be the first extension header; routers process it before any other extension.',
    );
  }

  const firstExtension = encodedExtensions[0];
  const firstExtensionOption = IPV6_EXTENSION_KINDS.find(
    (option) => option.type === firstExtension?.type,
  );
  const nextHeaderHelp =
    firstExtension === undefined
      ? 'Final upper-layer protocol. Extension headers can be added below.'
      : `Final upper-layer protocol. The base header points to the first extension (${firstExtension.type}${
          firstExtensionOption === undefined ? '' : ` - ${firstExtensionOption.label.replace(/^\d+ - /, '')}`
        }) automatically.`;

  function renderExtensionFields(built: BuiltExtension) {
    const { entry, errors: extensionErrors } = built;
    const id = entry.id;
    const key = (field: string) => extensionKey(id, field);
    const fieldError = (field: string) => extensionErrors[field] ?? null;
    const isBlurred = (field: string) => Boolean(blurred[key(field)]);
    const blur = (field: string) => markBlurred(key(field));

    switch (entry.kind) {
      case 'hopByHop':
      case 'destination':
      case 'hip':
      case 'shim6':
      case 'custom':
        return (
          <>
            {entry.kind === 'custom' ? (
              <NumberField
                id={key('customType')}
                label="Extension type"
                value={entry.customType}
                min={0}
                max={255}
                error={fieldError('customType')}
                blurred={isBlurred('customType')}
                help="IANA Next Header value (0-255). 253 and 254 are experimental."
                onChange={(value) => setExtensionField(id, 'customType', value)}
                onBlur={() => blur('customType')}
              />
            ) : null}
            <Field
              id={key('data')}
              label={dataLabel(entry.kind)}
              error={fieldError('data')}
              blurred={isBlurred('data')}
              wide
              help={extensionHelp(entry.kind)}
            >
              <textarea
                id={key('data')}
                rows={3}
                value={entry.data}
                spellCheck={false}
                placeholder={
                  entry.kind === 'hopByHop' || entry.kind === 'destination'
                    ? '05 02 00 00'
                    : '00 00 00 00 00 00'
                }
                onChange={(event) => setExtensionField(id, 'data', event.target.value)}
                onBlur={() => blur('data')}
              />
            </Field>
          </>
        );
      case 'routing':
        return (
          <>
            <NumberField
              id={key('routingType')}
              label="Routing type"
              value={entry.routingType}
              min={0}
              max={255}
              error={fieldError('routingType')}
              blurred={isBlurred('routingType')}
              help="Type 4 is Segment Routing (SRH); type 2 is MIPv6."
              onChange={(value) => setExtensionField(id, 'routingType', value)}
              onBlur={() => blur('routingType')}
            />
            <NumberField
              id={key('segmentsLeft')}
              label="Segments left"
              value={entry.segmentsLeft}
              min={0}
              max={255}
              error={fieldError('segmentsLeft')}
              blurred={isBlurred('segmentsLeft')}
              onChange={(value) => setExtensionField(id, 'segmentsLeft', value)}
              onBlur={() => blur('segmentsLeft')}
            />
            <Field
              id={key('data')}
              label={dataLabel(entry.kind)}
              error={fieldError('data')}
              blurred={isBlurred('data')}
              wide
              help={extensionHelp(entry.kind)}
            >
              <textarea
                id={key('data')}
                rows={3}
                value={entry.data}
                spellCheck={false}
                placeholder="00 00 00 00"
                onChange={(event) => setExtensionField(id, 'data', event.target.value)}
                onBlur={() => blur('data')}
              />
            </Field>
          </>
        );
      case 'fragment':
        return (
          <>
            <NumberField
              id={key('fragmentOffset')}
              label="Fragment offset"
              value={entry.fragmentOffset}
              min={0}
              max={0x1fff * 8}
              step={8}
              error={fieldError('fragmentOffset')}
              blurred={isBlurred('fragmentOffset')}
              help="Bytes, multiple of 8."
              onChange={(value) => setExtensionField(id, 'fragmentOffset', value)}
              onBlur={() => blur('fragmentOffset')}
            />
            <NumberField
              id={key('identification')}
              label="Identification"
              value={entry.identification}
              min={0}
              max={0xffffffff}
              error={fieldError('identification')}
              blurred={isBlurred('identification')}
              help="32-bit fragment identifier."
              onChange={(value) => setExtensionField(id, 'identification', value)}
              onBlur={() => blur('identification')}
            />
            <Field
              label="Flags"
              wide
              help="M = more fragments. The two reserved bits are zero."
            >
              <div className="checkbox-row">
                <label>
                  <input
                    type="checkbox"
                    checked={entry.moreFragments}
                    onChange={(event) =>
                      setExtensionField(id, 'moreFragments', event.target.checked)
                    }
                  />
                  M (more fragments)
                </label>
              </div>
            </Field>
          </>
        );
      case 'ah':
        return (
          <>
            <NumberField
              id={key('spi')}
              label="SPI"
              value={entry.spi}
              min={0}
              max={0xffffffff}
              error={fieldError('spi')}
              blurred={isBlurred('spi')}
              help="32-bit Security Parameters Index."
              onChange={(value) => setExtensionField(id, 'spi', value)}
              onBlur={() => blur('spi')}
            />
            <NumberField
              id={key('sequence')}
              label="Sequence"
              value={entry.sequence}
              min={0}
              max={0xffffffff}
              error={fieldError('sequence')}
              blurred={isBlurred('sequence')}
              help="32-bit anti-replay sequence number."
              onChange={(value) => setExtensionField(id, 'sequence', value)}
              onBlur={() => blur('sequence')}
            />
            <Field
              id={key('icv')}
              label={dataLabel(entry.kind)}
              error={fieldError('icv')}
              blurred={isBlurred('icv')}
              wide
              help={extensionHelp(entry.kind)}
            >
              <textarea
                id={key('icv')}
                rows={3}
                value={entry.icv}
                spellCheck={false}
                placeholder="00 00 00 00"
                onChange={(event) => setExtensionField(id, 'icv', event.target.value)}
                onBlur={() => blur('icv')}
              />
            </Field>
          </>
        );
      case 'mobility':
        return (
          <>
            <NumberField
              id={key('mobilityType')}
              label="Mobility type"
              value={entry.mobilityType}
              min={0}
              max={255}
              error={fieldError('mobilityType')}
              blurred={isBlurred('mobilityType')}
              onChange={(value) => setExtensionField(id, 'mobilityType', value)}
              onBlur={() => blur('mobilityType')}
            />
            <NumberField
              id={key('mobilityChecksum')}
              label="Checksum"
              value={entry.mobilityChecksum}
              min={0}
              max={0xffff}
              error={fieldError('mobilityChecksum')}
              blurred={isBlurred('mobilityChecksum')}
              help="16-bit checksum. Not computed automatically."
              onChange={(value) => setExtensionField(id, 'mobilityChecksum', value)}
              onBlur={() => blur('mobilityChecksum')}
            />
            <Field
              id={key('data')}
              label={dataLabel(entry.kind)}
              error={fieldError('data')}
              blurred={isBlurred('data')}
              wide
              help={extensionHelp(entry.kind)}
            >
              <textarea
                id={key('data')}
                rows={3}
                value={entry.data}
                spellCheck={false}
                placeholder="00 00 00 00"
                onChange={(event) => setExtensionField(id, 'data', event.target.value)}
                onBlur={() => blur('data')}
              />
            </Field>
          </>
        );
    }
  }

  return (
    <div className="builder">
      <div className="builder__form">
        <section className="card" aria-labelledby="ipv6-heading">
          <div className="card__head">
            <h2 id="ipv6-heading">IPv6 header</h2>
            <span className="meta">
              {IPV6_HEADER_BYTES}-byte base header
              {extensionLength > 0 ? ` + ${extensionLength} extension bytes` : ''}
            </span>
          </div>

          <div className="field-grid">
            <Field label="Version" help="Fixed at 6 for IPv6.">
              <span className="readonly-value">6</span>
            </Field>

            <NumberField
              id="ipv6-traffic-class"
              label="Traffic class"
              value={form.trafficClass}
              min={0}
              max={255}
              error={errors.trafficClass}
              blurred={blurred.trafficClass}
              help="8-bit DSCP/ECN field, 0-255."
              onChange={(value) => setField('trafficClass', value)}
              onBlur={() => markBlurred('trafficClass')}
            />

            <NumberField
              id="ipv6-flow-label"
              label="Flow label"
              value={form.flowLabel}
              min={0}
              max={0xfffff}
              error={errors.flowLabel}
              blurred={blurred.flowLabel}
              help="20-bit value, 0-1048575."
              onChange={(value) => setField('flowLabel', value)}
              onBlur={() => markBlurred('flowLabel')}
            />

            <NumberField
              id="ipv6-payload-length"
              label="Payload length"
              labelExtra={
                <AutoToggle
                  checked={form.payloadLengthAuto}
                  onChange={(checked) => {
                    setForm((previous) => ({
                      ...previous,
                      payloadLengthAuto: checked,
                      payloadLength: checked
                        ? previous.payloadLength
                        : String(computedPayloadLength),
                    }));
                    markChanged('payloadLength');
                  }}
                  ariaLabel="Calculate payload length automatically"
                />
              }
              value={payloadLengthFieldValue}
              min={0}
              max={0xffff}
              readOnly={form.payloadLengthAuto}
              error={payloadLengthError}
              blurred={form.payloadLengthAuto ? true : blurred.payloadLength}
              help={
                form.payloadLengthAuto
                  ? `${extensionLength}-byte extension chain + ${payloadBytes.length}-byte payload = ${computedPayloadLength} bytes.`
                  : 'Manual 0-65535 value. It may differ from the built payload to create a broken PDU.'
              }
              onChange={(value) => setField('payloadLength', value)}
              onBlur={() => markBlurred('payloadLength')}
            />

            <Field
              id="ipv6-next-header"
              label="Next header (final)"
              error={errors.nextHeader}
              blurred={blurred.nextHeader}
              help={nextHeaderHelp}
            >
              <div className="select-row">
                <select
                  id="ipv6-next-header"
                  value={form.nextHeaderChoice}
                  onChange={(event) => handleNextHeaderChoice(event.target.value)}
                  onBlur={() => markBlurred('nextHeader')}
                >
                  {IPV6_NEXT_HEADERS.map((option) => (
                    <option key={option.value} value={option.value}>
                      {option.label}
                    </option>
                  ))}
                </select>
                {form.nextHeaderChoice === 'custom' ? (
                  <input
                    type="number"
                    inputMode="numeric"
                    min={0}
                    max={255}
                    value={form.nextHeaderCustom}
                    aria-label="Custom next header number"
                    onChange={(event) => setField('nextHeaderCustom', event.target.value)}
                    onBlur={() => markBlurred('nextHeader')}
                  />
                ) : null}
              </div>
            </Field>

            <NumberField
              id="ipv6-hop-limit"
              label="Hop limit"
              value={form.hopLimit}
              min={0}
              max={255}
              error={errors.hopLimit}
              blurred={blurred.hopLimit}
              help="Decremented by each router, 0-255."
              onChange={(value) => setField('hopLimit', value)}
              onBlur={() => markBlurred('hopLimit')}
            />

            <Field
              id="ipv6-source"
              label="Source address"
              error={errors.source}
              blurred={blurred.source}
              wide
              help='Accepts "::" compression. Normalized to eight hextets on blur.'
            >
              <input
                id="ipv6-source"
                type="text"
                value={form.source}
                spellCheck={false}
                autoComplete="off"
                placeholder="2001:db8::1"
                aria-invalid={Boolean(errors.source)}
                aria-describedby={errors.source ? 'ipv6-source-error' : undefined}
                onChange={(event) => setField('source', event.target.value)}
                onBlur={() => handleAddressBlur('source')}
              />
            </Field>

            <Field
              id="ipv6-destination"
              label="Destination address"
              error={errors.destination}
              blurred={blurred.destination}
              wide
              help='Accepts "::" compression. Normalized to eight hextets on blur.'
            >
              <input
                id="ipv6-destination"
                type="text"
                value={form.destination}
                spellCheck={false}
                autoComplete="off"
                placeholder="2001:db8::2"
                aria-invalid={Boolean(errors.destination)}
                aria-describedby={errors.destination ? 'ipv6-destination-error' : undefined}
                onChange={(event) => setField('destination', event.target.value)}
                onBlur={() => handleAddressBlur('destination')}
              />
            </Field>
          </div>
        </section>

        <section className="card" aria-labelledby="ipv6-ext-heading">
          <div className="card__head">
            <h2 id="ipv6-ext-heading">Extension headers</h2>
            <span className="meta">
              {form.extensions.length} header{form.extensions.length === 1 ? '' : 's'} &middot;{' '}
              {extensionLength} bytes
            </span>
          </div>

          <div className="extensions">
            <div className="extension-add">
              <select
                aria-label="Extension header template"
                value={extensionTemplate}
                onChange={(event) =>
                  setExtensionTemplate(event.target.value as Ipv6ExtensionKind)
                }
              >
                {IPV6_EXTENSION_KINDS.map((option) => (
                  <option key={option.value} value={option.value}>
                    {option.label}
                  </option>
                ))}
              </select>
              <button
                type="button"
                className="btn btn--secondary btn--small"
                onClick={addExtension}
                disabled={form.extensions.length >= IPV6_EXTENSION_MAX_HEADERS}
                title={
                  form.extensions.length >= IPV6_EXTENSION_MAX_HEADERS
                    ? `Maximum ${IPV6_EXTENSION_MAX_HEADERS} extension headers reached`
                    : undefined
                }
              >
                Add extension
              </button>
            </div>

            {chainIssues.map((issue) => (
              <p
                key={issue.message}
                className={`notice notice--${issue.severity === 'error' ? 'error' : 'warn'}`}
                role="alert"
              >
                {issue.message}
              </p>
            ))}

            {form.extensions.length === 0 ? (
              <p className="empty-hint">
                No extension headers. The base header points directly to the final next
                header.
              </p>
            ) : (
              <div className="extension-list">
                {builtExtensions.map((built, index) => (
                  <div className="extension-card" key={built.entry.id}>
                    <div className="extension-card__head">
                      <div className="extension-card__title-group">
                        <span className="extension-card__title">
                          {extensionTitle(built.entry.kind)}
                        </span>
                        <span className="meta">
                          type {built.encoded.type} &middot; {built.encoded.bytes.length} bytes
                        </span>
                      </div>
                      <div className="extension-card__actions">
                        <button
                          type="button"
                          className="icon-btn"
                          aria-label={`Move extension ${index + 1} up`}
                          disabled={index === 0}
                          onClick={() => moveExtension(index, -1)}
                        >
                          &uarr;
                        </button>
                        <button
                          type="button"
                          className="icon-btn"
                          aria-label={`Move extension ${index + 1} down`}
                          disabled={index === form.extensions.length - 1}
                          onClick={() => moveExtension(index, 1)}
                        >
                          &darr;
                        </button>
                        <button
                          type="button"
                          className="icon-btn"
                          aria-label={`Remove extension ${index + 1}`}
                          onClick={() => removeExtension(built.entry.id)}
                        >
                          &times;
                        </button>
                      </div>
                    </div>
                    <div className="extension-grid">
                      {renderExtensionFields(built)}
                    </div>
                  </div>
                ))}
              </div>
            )}
          </div>
        </section>

        <section className="card" aria-labelledby="ipv6-payload-heading">
          <div className="card__head">
            <h2 id="ipv6-payload-heading">Payload data</h2>
            <span className="meta">
              {payloadBytes.length} byte{payloadBytes.length === 1 ? '' : 's'}
            </span>
          </div>

          <div className="field-grid">
            <Field
              id="ipv6-payload"
              label="Payload (hex)"
              error={errors.payload}
              blurred={blurred.payload}
              wide
              help={
                form.payloadLengthAuto
                  ? `Appended after the extension chain. Auto payload length includes ${extensionLength} extension byte(s) + ${payloadBytes.length} payload byte(s) = ${computedPayloadLength} bytes.`
                  : `Appended after the extension chain. Payload length is manual, so it may not match these ${payloadBytes.length} payload byte(s).`
              }
            >
              <textarea
                id="ipv6-payload"
                rows={6}
                value={form.payload}
                spellCheck={false}
                placeholder="de ad be ef"
                onChange={(event) => setField('payload', event.target.value)}
                onBlur={() => markBlurred('payload')}
              />
            </Field>
          </div>
        </section>
      </div>

      <HexPreview
        bytes={bytes}
        fileName="ipv6-pdu.bin"
        hasErrors={hasErrors}
        errors={chainErrors}
        warnings={warnings}
      />
    </div>
  );
}
