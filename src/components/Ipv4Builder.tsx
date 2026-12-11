import { useEffect, useState } from 'react';
import type { ClipboardEvent, FocusEvent } from 'react';
import { AutoToggle, Field, NumberField } from './Field';
import { HexPreview } from './HexPreview';
import { Ipv4Pdu, IPV4_MIN_HEADER_BYTES, type Ipv4PduFields } from '../core/ipv4';
import { bytesToHexStream } from '../core/hex';
import {
  parseHexByte,
  parseHexBytes,
  parseIntegerText,
  resizeBytes,
  toClampedInteger,
  toIpv4Octets,
  validateIntegerText,
  validateIpv4OctetGroup,
} from '../core/fields';
import { IPV4_PROTOCOLS } from '../core/protocols';

type OctetTuple = [string, string, string, string];
type OptionRow = [string, string, string, string];
type AddressField = 'source' | 'destination';

const MAX_OPTION_ROWS = 10;

interface Ipv4FormState {
  ihl: string;
  ihlAuto: boolean;
  tos: string;
  totalLength: string;
  totalLengthAuto: boolean;
  identification: string;
  reserved: boolean;
  df: boolean;
  mf: boolean;
  fragmentOffset: string;
  ttl: string;
  protocolChoice: string;
  protocolCustom: string;
  checksumAuto: boolean;
  checksumManual: string;
  source: OctetTuple;
  destination: OctetTuple;
  optionRows: OptionRow[];
  payload: string;
}

const INITIAL_STATE: Ipv4FormState = {
  ihl: '5',
  ihlAuto: true,
  tos: '0',
  totalLength: '20',
  totalLengthAuto: true,
  identification: '0',
  reserved: false,
  df: false,
  mf: false,
  fragmentOffset: '0',
  ttl: '64',
  protocolChoice: '6',
  protocolCustom: '6',
  checksumAuto: true,
  checksumManual: '0',
  source: ['192', '168', '0', '1'],
  destination: ['192', '168', '0', '2'],
  optionRows: [],
  payload: '',
};

function replaceOctet(current: OctetTuple, index: number, value: string): OctetTuple {
  const next = [...current] as OctetTuple;
  next[index] = value;
  return next;
}

function replaceOptionByte(current: OptionRow, index: number, value: string): OptionRow {
  const next = [...current] as OptionRow;
  next[index] = value;
  return next;
}

export interface Ipv4BuilderProps {
  /** When provided, the builder starts from this PDU instead of its defaults. */
  initialBytes?: Uint8Array;
  /** Reports the live preview so the app can save the current PDU. */
  onPreviewChange?: (bytes: Uint8Array, hasErrors: boolean, hex: string) => void;
}

function bytesToOptionRows(options: Uint8Array): OptionRow[] {
  const rows: OptionRow[] = [];
  for (let offset = 0; offset < options.length; offset += 4) {
    const row = Array.from(options.subarray(offset, offset + 4), (byte) =>
      byte.toString(16).toUpperCase().padStart(2, '0'),
    );
    rows.push([row[0] ?? '00', row[1] ?? '00', row[2] ?? '00', row[3] ?? '00']);
  }
  return rows;
}

/**
 * Convert an existing IPv4 packet into editable form state. Automatic fields
 * are switched off so the imported bytes are preserved exactly, including a
 * bad checksum or a total length that disagrees with the payload.
 */
function createIpv4FormState(bytes: Uint8Array): Ipv4FormState {
  const pdu = Ipv4Pdu.fromByteArray(bytes);
  const knownProtocol = IPV4_PROTOCOLS.some(
    (option) => option.value !== 'custom' && Number(option.value) === pdu.protocol,
  );

  return {
    ihl: String(pdu.ihl),
    ihlAuto: false,
    tos: String(pdu.tos),
    totalLength: String(pdu.totalLength),
    totalLengthAuto: false,
    identification: String(pdu.identification),
    reserved: pdu.flags.reserved,
    df: pdu.flags.df,
    mf: pdu.flags.mf,
    fragmentOffset: String(pdu.fragmentOffsetBytes),
    ttl: String(pdu.ttl),
    protocolChoice: knownProtocol ? String(pdu.protocol) : 'custom',
    protocolCustom: String(pdu.protocol),
    checksumAuto: false,
    checksumManual: String(pdu.checksum ?? 0),
    source: [String(pdu.source[0]), String(pdu.source[1]), String(pdu.source[2]), String(pdu.source[3])],
    destination: [
      String(pdu.destination[0]),
      String(pdu.destination[1]),
      String(pdu.destination[2]),
      String(pdu.destination[3]),
    ],
    optionRows: bytesToOptionRows(pdu.options),
    payload: bytesToHexStream(pdu.payload),
  };
}

export function Ipv4Builder({ initialBytes, onPreviewChange }: Ipv4BuilderProps = {}) {
  const [form, setForm] = useState<Ipv4FormState>(() =>
    initialBytes === undefined ? INITIAL_STATE : createIpv4FormState(initialBytes),
  );
  const [blurred, setBlurred] = useState<Record<string, boolean>>({});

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

  function setField<K extends keyof Ipv4FormState>(key: K, value: Ipv4FormState[K]) {
    setForm((previous) => ({ ...previous, [key]: value }));
    markChanged(String(key));
  }

  function handleOctetChange(key: AddressField, index: number, raw: string) {
    if (!/^\d*$/.test(raw)) {
      return;
    }
    setForm((previous) => ({
      ...previous,
      [key]: replaceOctet(previous[key], index, raw),
    }));
    markChanged(key);
  }

  function handleOctetPaste(key: AddressField, index: number, event: ClipboardEvent<HTMLInputElement>) {
    const text = event.clipboardData.getData('text').trim();
    if (!text.includes('.')) {
      return;
    }

    event.preventDefault();
    const parts = text.split('.');

    setForm((previous) => {
      let next = previous[key];
      parts.forEach((part, offset) => {
        const target = index + offset;
        if (target < 4) {
          next = replaceOctet(next, target, part.replace(/\D/g, '').slice(0, 3));
        }
      });
      return { ...previous, [key]: next };
    });
    markChanged(key);
  }

  function handleOctetBlur(key: AddressField, event: FocusEvent<HTMLInputElement>) {
    const next = event.relatedTarget;
    if (next instanceof Node && event.currentTarget.parentElement?.contains(next)) {
      return;
    }
    markBlurred(key);
  }

  function handleProtocolChoice(value: string) {
    setForm((previous) => ({
      ...previous,
      protocolChoice: value,
      protocolCustom: value === 'custom' ? previous.protocolChoice : value,
    }));
    markChanged('protocol');
  }

  function addOptionRow() {
    setForm((previous) => {
      if (previous.optionRows.length >= MAX_OPTION_ROWS) {
        return previous;
      }
      return { ...previous, optionRows: [...previous.optionRows, ['', '', '', '']] };
    });
    markChanged('options');
  }

  function removeOptionRow(index: number) {
    setForm((previous) => ({
      ...previous,
      optionRows: previous.optionRows.filter((_, rowIndex) => rowIndex !== index),
    }));
    markChanged('options');
  }

  function setOptionByte(rowIndex: number, byteIndex: number, raw: string) {
    if (!/^[0-9a-fA-F]{0,2}$/.test(raw)) {
      return;
    }

    setForm((previous) => ({
      ...previous,
      optionRows: previous.optionRows.map((row, index) =>
        index === rowIndex
          ? replaceOptionByte(row, byteIndex, raw.toUpperCase())
          : row,
      ),
    }));
    markChanged('options');
  }

  function normalizeOptionByte(rowIndex: number, byteIndex: number) {
    setForm((previous) => {
      const row = previous.optionRows[rowIndex];
      if (row === undefined) {
        return previous;
      }
      const raw = row[byteIndex] ?? '';
      if (raw === '') {
        return previous;
      }
      const normalized = raw.padStart(2, '0').toUpperCase();
      if (normalized === raw) {
        return previous;
      }
      const rows = [...previous.optionRows];
      rows[rowIndex] = replaceOptionByte(row, byteIndex, normalized);
      return { ...previous, optionRows: rows };
    });
  }

  const ihl = form.ihlAuto ? 5 + form.optionRows.length : Number(form.ihl);
  const headerLength = ihl * 4;
  const optionsCapacity = Math.max(0, (ihl - 5) * 4);

  const optionBytesRaw = new Uint8Array(form.optionRows.length * 4);
  form.optionRows.forEach((row, rowIndex) => {
    row.forEach((raw, byteIndex) => {
      optionBytesRaw[rowIndex * 4 + byteIndex] =
        raw.trim() === '' ? 0 : (parseHexByte(raw) ?? 0);
    });
  });

  const optionsBytes = resizeBytes(optionBytesRaw, optionsCapacity);
  const optionsOverflow =
    optionBytesRaw.length > optionsCapacity
      ? `IHL ${ihl} allows ${optionsCapacity} option bytes, but ${form.optionRows.length} rows (${optionBytesRaw.length} bytes) are present. Extra rows are omitted from the preview; enable auto IHL or increase IHL.`
      : null;

  const payloadParsed = parseHexBytes(form.payload, undefined, 'Payload');
  const payloadBytes = payloadParsed.bytes;
  const computedTotalLength = headerLength + payloadBytes.length;

  const totalLengthFieldValue = form.totalLengthAuto
    ? String(computedTotalLength)
    : form.totalLength;
  const totalLengthError = form.totalLengthAuto
    ? computedTotalLength > 0xffff
      ? `Total header + payload length is ${computedTotalLength} bytes; the field can hold at most 65535. Reduce the payload.`
      : null
    : validateIntegerText(form.totalLength, {
        min: 0,
        max: 0xffff,
        label: 'Total length',
      });

  const manualTotalLength = parseIntegerText(form.totalLength);
  const totalLengthWarning =
    !form.totalLengthAuto &&
    manualTotalLength !== null &&
    manualTotalLength <= 0xffff &&
    manualTotalLength !== computedTotalLength
      ? `Total length field is ${manualTotalLength}, but the built PDU is ${computedTotalLength} bytes (${headerLength}-byte header + ${payloadBytes.length}-byte payload). The field keeps your value.`
      : null;

  const errors = {
    tos: validateIntegerText(form.tos, { min: 0, max: 255, label: 'ToS' }),
    totalLength: totalLengthError,
    identification: validateIntegerText(form.identification, {
      min: 0,
      max: 0xffff,
      label: 'Identification',
    }),
    fragmentOffset: validateIntegerText(form.fragmentOffset, {
      min: 0,
      max: 0x1fff * 8,
      multipleOf: 8,
      label: 'Fragment offset',
    }),
    ttl: validateIntegerText(form.ttl, { min: 0, max: 255, label: 'TTL' }),
    protocol:
      form.protocolChoice === 'custom'
        ? validateIntegerText(form.protocolCustom, { min: 0, max: 255, label: 'Protocol' })
        : null,
    checksum: form.checksumAuto
      ? null
      : validateIntegerText(form.checksumManual, {
          min: 0,
          max: 0xffff,
          label: 'Header checksum',
        }),
    source: validateIpv4OctetGroup(form.source, 'Source address'),
    destination: validateIpv4OctetGroup(form.destination, 'Destination address'),
    payload: payloadParsed.error,
  };

  const pduFieldsBase: Ipv4PduFields = {
    ihl,
    tos: toClampedInteger(form.tos, 0, 255, 0),
    totalLength: form.totalLengthAuto
      ? Math.min(computedTotalLength, 0xffff)
      : toClampedInteger(form.totalLength, 0, 0xffff, computedTotalLength),
    identification: toClampedInteger(form.identification, 0, 0xffff, 0),
    flags: { reserved: form.reserved, df: form.df, mf: form.mf },
    fragmentOffsetBytes: toClampedInteger(form.fragmentOffset, 0, 0x1fff * 8, 0),
    ttl: toClampedInteger(form.ttl, 0, 255, 64),
    protocol:
      form.protocolChoice === 'custom'
        ? toClampedInteger(form.protocolCustom, 0, 255, 0)
        : Number(form.protocolChoice),
    checksum: null,
    source: toIpv4Octets(form.source),
    destination: toIpv4Octets(form.destination),
    options: optionsBytes,
    payload: payloadBytes,
  };

  const basePdu = new Ipv4Pdu(pduFieldsBase);
  const computedChecksum = basePdu.computedChecksum();
  const computedChecksumText = computedChecksum.toString(16).toUpperCase().padStart(4, '0');

  const checksumFieldValue = form.checksumAuto
    ? String(computedChecksum)
    : form.checksumManual;
  const manualChecksum = parseIntegerText(form.checksumManual);
  const checksumWarning =
    !form.checksumAuto &&
    manualChecksum !== null &&
    manualChecksum <= 0xffff &&
    manualChecksum !== computedChecksum
      ? `Manual checksum 0x${manualChecksum.toString(16).toUpperCase().padStart(4, '0')} differs from the computed header checksum 0x${computedChecksumText}. The field keeps your value.`
      : null;

  const pdu = new Ipv4Pdu({
    ...pduFieldsBase,
    checksum: form.checksumAuto
      ? null
      : toClampedInteger(form.checksumManual, 0, 0xffff, computedChecksum),
  });
  const bytes = pdu.toByteArray();
  const hasErrors =
    optionsOverflow !== null ||
    Object.values(errors).some((error) => error !== null);
  const warnings: string[] = [];
  if (totalLengthWarning !== null) {
    warnings.push(totalLengthWarning);
  }
  if (checksumWarning !== null) {
    warnings.push(checksumWarning);
  }

  const previewHex = bytesToHexStream(bytes);
  useEffect(() => {
    onPreviewChange?.(bytes, hasErrors, previewHex);
    // previewHex is the stable representation of the freshly built bytes.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [previewHex, hasErrors, onPreviewChange]);

  function handleIhlAutoChange(checked: boolean) {
    setForm((previous) => ({
      ...previous,
      ihlAuto: checked,
      ihl: String(5 + previous.optionRows.length),
    }));
    markChanged('ihl');
  }

  function handleTotalLengthAutoChange(checked: boolean) {
    setForm((previous) => ({
      ...previous,
      totalLengthAuto: checked,
      totalLength: checked ? previous.totalLength : String(computedTotalLength),
    }));
    markChanged('totalLength');
  }

  function handleChecksumAutoChange(checked: boolean) {
    setForm((previous) => ({
      ...previous,
      checksumAuto: checked,
      checksumManual: checked ? previous.checksumManual : String(computedChecksum),
    }));
    markChanged('checksum');
  }

  return (
    <div className="builder">
      <div className="builder__form">
        <section className="card" aria-labelledby="ipv4-heading">
          <div className="card__head">
            <h2 id="ipv4-heading">IPv4 header</h2>
            <span className="meta">{headerLength}-byte header</span>
          </div>

          <div className="field-grid">
            <Field label="Version" help="Fixed at 4 for IPv4.">
              <span className="readonly-value">4</span>
            </Field>

            <Field
              id="ipv4-ihl"
              label="IHL"
              labelExtra={
                <AutoToggle
                  checked={form.ihlAuto}
                  onChange={handleIhlAutoChange}
                  ariaLabel="Calculate IHL automatically"
                />
              }
              help={
                form.ihlAuto
                  ? `Computed as 5 + ${form.optionRows.length} option row(s) = ${ihl} words (${headerLength} bytes). Filling or emptying a row does not change it.`
                  : `Manual IHL, 5-15 words. ${optionsCapacity} option bytes fit this header; ${form.optionRows.length} row(s) are present.`
              }
            >
              <select
                id="ipv4-ihl"
                value={String(ihl)}
                disabled={form.ihlAuto}
                onChange={(event) => setField('ihl', event.target.value)}
              >
                {Array.from({ length: 11 }, (_, index) => index + 5).map((words) => (
                  <option key={words} value={words}>
                    {words} ({words * 4} bytes)
                  </option>
                ))}
              </select>
            </Field>

            <NumberField
              id="ipv4-tos"
              label="Type of service (ToS)"
              value={form.tos}
              min={0}
              max={255}
              error={errors.tos}
              blurred={blurred.tos}
              help="8-bit DSCP/ECN field, 0-255."
              onChange={(value) => setField('tos', value)}
              onBlur={() => markBlurred('tos')}
            />

            <NumberField
              id="ipv4-total-length"
              label="Total length"
              labelExtra={
                <AutoToggle
                  checked={form.totalLengthAuto}
                  onChange={handleTotalLengthAutoChange}
                  ariaLabel="Calculate total length automatically"
                />
              }
              value={totalLengthFieldValue}
              min={0}
              max={0xffff}
              readOnly={form.totalLengthAuto}
              error={totalLengthError}
              blurred={form.totalLengthAuto ? true : blurred.totalLength}
              help={
                form.totalLengthAuto
                  ? `${headerLength}-byte header + ${payloadBytes.length}-byte payload = ${computedTotalLength} bytes.`
                  : 'Manual 0-65535 value. It may differ from the actual built length to create a broken PDU.'
              }
              onChange={(value) => setField('totalLength', value)}
              onBlur={() => markBlurred('totalLength')}
            />

            <NumberField
              id="ipv4-identification"
              label="Identification"
              value={form.identification}
              min={0}
              max={0xffff}
              error={errors.identification}
              blurred={blurred.identification}
              help="16-bit fragment group identifier."
              onChange={(value) => setField('identification', value)}
              onBlur={() => markBlurred('identification')}
            />

            <Field
              label="Flags"
              help="Standard bit order: Reserved (0x4), DF (0x2), MF (0x1)."
            >
              <div className="checkbox-row">
                <label>
                  <input
                    type="checkbox"
                    checked={form.reserved}
                    onChange={(event) => setField('reserved', event.target.checked)}
                  />
                  Reserved
                </label>
                <label>
                  <input
                    type="checkbox"
                    checked={form.df}
                    onChange={(event) => setField('df', event.target.checked)}
                  />
                  DF
                </label>
                <label>
                  <input
                    type="checkbox"
                    checked={form.mf}
                    onChange={(event) => setField('mf', event.target.checked)}
                  />
                  MF
                </label>
              </div>
            </Field>

            <NumberField
              id="ipv4-fragment-offset"
              label="Fragment offset"
              value={form.fragmentOffset}
              min={0}
              max={0x1fff * 8}
              step={8}
              error={errors.fragmentOffset}
              blurred={blurred.fragmentOffset}
              help="Bytes, multiple of 8. Stored as a 13-bit value in 8-byte units."
              onChange={(value) => setField('fragmentOffset', value)}
              onBlur={() => markBlurred('fragmentOffset')}
            />

            <NumberField
              id="ipv4-ttl"
              label="TTL"
              value={form.ttl}
              min={0}
              max={255}
              error={errors.ttl}
              blurred={blurred.ttl}
              help="Time to live, decremented by each router."
              onChange={(value) => setField('ttl', value)}
              onBlur={() => markBlurred('ttl')}
            />

            <Field
              id="ipv4-protocol"
              label="Protocol"
              error={errors.protocol}
              blurred={blurred.protocol}
              help="Common transport protocols, or a custom 0-255 value."
            >
              <div className="select-row">
                <select
                  id="ipv4-protocol"
                  value={form.protocolChoice}
                  onChange={(event) => handleProtocolChoice(event.target.value)}
                  onBlur={() => markBlurred('protocol')}
                >
                  {IPV4_PROTOCOLS.map((option) => (
                    <option key={option.value} value={option.value}>
                      {option.label}
                    </option>
                  ))}
                </select>
                {form.protocolChoice === 'custom' ? (
                  <input
                    type="number"
                    inputMode="numeric"
                    min={0}
                    max={255}
                    value={form.protocolCustom}
                    aria-label="Custom protocol number"
                    onChange={(event) => setField('protocolCustom', event.target.value)}
                    onBlur={() => markBlurred('protocol')}
                  />
                ) : null}
              </div>
            </Field>

            <NumberField
              id="ipv4-checksum"
              label="Header checksum"
              labelExtra={
                <AutoToggle
                  checked={form.checksumAuto}
                  onChange={handleChecksumAutoChange}
                  ariaLabel="Calculate header checksum automatically"
                />
              }
              value={checksumFieldValue}
              min={0}
              max={0xffff}
              readOnly={form.checksumAuto}
              error={errors.checksum}
              blurred={blurred.checksum}
              help={
                form.checksumAuto
                  ? 'Computed from the header and options. Uncheck Auto to enter a manual value.'
                  : `Computed value is 0x${computedChecksumText}. Enter any 0-65535 value; mismatches are allowed.`
              }
              onChange={(value) => setField('checksumManual', value)}
              onBlur={() => markBlurred('checksum')}
            />

            <Field
              id="ipv4-source"
              label="Source address"
              error={errors.source}
              blurred={blurred.source}
              wide
              help="Four octets, each 0-255. Paste a full dotted address to fill all four."
            >
              <div className="octets">
                {form.source.map((value, index) => (
                  <input
                    key={index}
                    id={index === 0 ? 'ipv4-source' : undefined}
                    type="number"
                    inputMode="numeric"
                    min={0}
                    max={255}
                    value={value}
                    aria-label={`Source address octet ${index + 1}`}
                    onChange={(event) => handleOctetChange('source', index, event.target.value)}
                    onPaste={(event) => handleOctetPaste('source', index, event)}
                    onBlur={(event) => handleOctetBlur('source', event)}
                  />
                ))}
              </div>
            </Field>

            <Field
              id="ipv4-destination"
              label="Destination address"
              error={errors.destination}
              blurred={blurred.destination}
              wide
              help="Four octets, each 0-255. Paste a full dotted address to fill all four."
            >
              <div className="octets">
                {form.destination.map((value, index) => (
                  <input
                    key={index}
                    id={index === 0 ? 'ipv4-destination' : undefined}
                    type="number"
                    inputMode="numeric"
                    min={0}
                    max={255}
                    value={value}
                    aria-label={`Destination address octet ${index + 1}`}
                    onChange={(event) =>
                      handleOctetChange('destination', index, event.target.value)
                    }
                    onPaste={(event) => handleOctetPaste('destination', index, event)}
                    onBlur={(event) => handleOctetBlur('destination', event)}
                  />
                ))}
              </div>
            </Field>

            <Field
              label="Header options"
              wide
              help="Each row is one 32-bit word (4 bytes). With auto IHL, adding or removing rows changes IHL; editing byte values does not. Up to 10 rows (60-byte header)."
            >
              <div className="options-editor">
                <div className="options-editor__bar">
                  <span className="meta">
                    {form.optionRows.length} of {MAX_OPTION_ROWS} rows &middot;{' '}
                    {optionBytesRaw.length} bytes
                  </span>
                  <button
                    type="button"
                    className="btn btn--secondary btn--small"
                    onClick={addOptionRow}
                    disabled={form.optionRows.length >= MAX_OPTION_ROWS}
                  >
                    Add row
                  </button>
                </div>

                {optionsOverflow ? (
                  <p className="notice notice--warn" role="alert">
                    {optionsOverflow}
                  </p>
                ) : null}

                {form.optionRows.length === 0 ? (
                  <p className="empty-hint">
                    No option rows. The header is {headerLength} bytes.
                  </p>
                ) : (
                  <div className="option-rows">
                    {form.optionRows.map((row, rowIndex) => (
                      <div className="option-row" key={rowIndex}>
                        <span className="option-row__label">
                          Bytes {IPV4_MIN_HEADER_BYTES + rowIndex * 4}-
                          {IPV4_MIN_HEADER_BYTES + rowIndex * 4 + 3}
                        </span>
                        <div className="option-row__bytes">
                          {row.map((value, byteIndex) => (
                            <input
                              key={byteIndex}
                              type="text"
                              inputMode="text"
                              maxLength={2}
                              value={value}
                              placeholder="00"
                              aria-label={`Option row ${rowIndex + 1}, byte ${byteIndex + 1}`}
                              onChange={(event) =>
                                setOptionByte(rowIndex, byteIndex, event.target.value)
                              }
                              onBlur={() => normalizeOptionByte(rowIndex, byteIndex)}
                            />
                          ))}
                        </div>
                        <button
                          type="button"
                          className="icon-btn"
                          aria-label={`Remove option row ${rowIndex + 1}`}
                          onClick={() => removeOptionRow(rowIndex)}
                        >
                          &times;
                        </button>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            </Field>
          </div>
        </section>

        <section className="card" aria-labelledby="ipv4-payload-heading">
          <div className="card__head">
            <h2 id="ipv4-payload-heading">Payload data</h2>
            <span className="meta">
              {payloadBytes.length} byte{payloadBytes.length === 1 ? '' : 's'}
            </span>
          </div>

          <div className="field-grid">
            <Field
              id="ipv4-payload"
              label="Payload (hex)"
              error={errors.payload}
              blurred={blurred.payload}
              wide
              help={
                form.totalLengthAuto
                  ? `Appended after the ${headerLength}-byte header. Auto total length includes these bytes (${computedTotalLength} bytes total).`
                  : `Appended after the ${headerLength}-byte header. Total length is manual, so it may not match these ${payloadBytes.length} payload bytes.`
              }
            >
              <textarea
                id="ipv4-payload"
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
        fileName="ipv4-pdu.bin"
        hasErrors={hasErrors}
        warnings={warnings}
      />
    </div>
  );
}
