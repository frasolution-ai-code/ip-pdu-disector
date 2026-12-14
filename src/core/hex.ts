const HEX = '0123456789ABCDEF';

function byteToHex(byte: number): string {
  return `${HEX[(byte >>> 4) & 0x0f]}${HEX[byte & 0x0f]}`;
}

/** Single-line, space-separated uppercase hex: "45 00 00 31 ...". */
export function bytesToHexStream(bytes: Uint8Array): string {
  const parts: string[] = [];
  for (const byte of bytes) {
    parts.push(byteToHex(byte));
  }
  return parts.join(' ');
}

/**
 * xxd-like dump: hex offset, 16 bytes per line (split into two groups of
 * eight), then an ASCII rendering of printable bytes.
 */
export function bytesToHexDump(bytes: Uint8Array, bytesPerLine = 16): string {
  if (bytes.length === 0) {
    return '';
  }

  const half = Math.ceil(bytesPerLine / 2);
  const lines: string[] = [];

  for (let offset = 0; offset < bytes.length; offset += bytesPerLine) {
    const slice = bytes.subarray(offset, offset + bytesPerLine);
    const tokens = Array.from(slice, byteToHex);

    const left = tokens.slice(0, half).join(' ');
    const right = tokens.slice(half).join(' ');
    const hex = (right ? `${left}  ${right}` : left).padEnd(bytesPerLine * 3, ' ');

    const ascii = Array.from(
      slice,
      (byte) => (byte >= 0x20 && byte <= 0x7e ? String.fromCharCode(byte) : '.'),
    ).join('');

    lines.push(`${offset.toString(16).padStart(8, '0')}  ${hex} |${ascii}|`);
  }

  return lines.join('\n');
}

/** Java source snippet: byte[] pdu = { 0x45, 0x00, ... }; */
export function bytesToJavaArrayString(bytes: Uint8Array, bytesPerLine = 12): string {
  if (bytes.length === 0) {
    return 'byte[] pdu = {};';
  }

  const lines: string[] = [];

  for (let offset = 0; offset < bytes.length; offset += bytesPerLine) {
    const chunk = Array.from(
      bytes.subarray(offset, offset + bytesPerLine),
      (byte) => `(byte) 0x${byteToHex(byte)}`,
    );
    lines.push(`    ${chunk.join(', ')}`);
  }

  return `byte[] pdu = {\n${lines.join(',\n')}\n};`;
}
