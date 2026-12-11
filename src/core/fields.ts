export interface IntegerValidationOptions {
  min: number;
  max: number;
  label: string;
  multipleOf?: number;
}

/** Clamp a finite integer into [min, max]. Non-finite values use `min`. */
export function clampInteger(value: number, min: number, max: number): number {
  if (!Number.isFinite(value)) {
    return min;
  }
  return Math.min(max, Math.max(min, Math.trunc(value)));
}

/** Strict decimal integer parser (no sign, exponent, or decimal point). */
export function parseIntegerText(raw: string): number | null {
  const text = raw.trim();
  if (!/^\d+$/.test(text)) {
    return null;
  }
  const value = Number(text);
  return Number.isSafeInteger(value) ? value : null;
}

/** Validate a form string as an integer in a range, with optional step. */
export function validateIntegerText(raw: string, options: IntegerValidationOptions): string | null {
  const { min, max, label, multipleOf } = options;

  if (raw.trim() === '') {
    return `${label} is required.`;
  }

  const value = parseIntegerText(raw);
  if (value === null) {
    return `${label} must be a whole number.`;
  }

  if (value < min || value > max) {
    return `${label} must be between ${min} and ${max}.`;
  }

  if (multipleOf !== undefined && value % multipleOf !== 0) {
    return `${label} must be a multiple of ${multipleOf}.`;
  }

  return null;
}

/** Parse a form string, falling back when empty/invalid, then clamp. */
export function toClampedInteger(raw: string, min: number, max: number, fallback: number): number {
  const value = parseIntegerText(raw);
  return clampInteger(value ?? fallback, min, max);
}

export interface ParsedHexBytes {
  bytes: Uint8Array;
  error: string | null;
}

/**
 * Parse a loose hex byte string such as "01 02 03", "010203" or "0x01, 0x02".
 * Spaces, commas and 0x prefixes are ignored. When `expectedLength` is given
 * and parsing succeeds with the wrong length, the parsed bytes are still
 * returned so callers can preview them (after padding/truncating).
 */
export function parseHexBytes(raw: string, expectedLength?: number, label = 'Options'): ParsedHexBytes {
  const cleaned = raw.replace(/0x/gi, '').replace(/[\s,]+/g, '');

  if (cleaned === '') {
    if (expectedLength === undefined || expectedLength === 0) {
      return { bytes: new Uint8Array(0), error: null };
    }
    return {
      bytes: new Uint8Array(expectedLength),
      error: `${label}: expected ${expectedLength} bytes, got 0.`,
    };
  }

  if (!/^[0-9a-fA-F]+$/.test(cleaned)) {
    return {
      bytes: new Uint8Array(expectedLength ?? 0),
      error: `${label} must contain only hexadecimal digits.`,
    };
  }

  if (cleaned.length % 2 !== 0) {
    return {
      bytes: new Uint8Array(expectedLength ?? 0),
      error: `${label} must contain whole bytes (an even number of hex digits).`,
    };
  }

  const bytes = new Uint8Array(cleaned.length / 2);
  for (let index = 0; index < bytes.length; index += 1) {
    bytes[index] = Number.parseInt(cleaned.slice(index * 2, index * 2 + 2), 16);
  }

  if (expectedLength !== undefined && bytes.length !== expectedLength) {
    return {
      bytes,
      error: `${label}: expected ${expectedLength} bytes, got ${bytes.length}.`,
    };
  }

  return { bytes, error: null };
}

/** Parse one or two hex digits as a byte (0x00-0xFF). Empty input is not valid. */
export function parseHexByte(raw: string): number | null {
  const text = raw.trim();
  if (!/^[0-9a-fA-F]{1,2}$/.test(text)) {
    return null;
  }
  return Number.parseInt(text, 16);
}

/** Pad with zero bytes or truncate to exactly `length` bytes. */
export function resizeBytes(bytes: Uint8Array, length: number): Uint8Array {
  if (bytes.length === length) {
    return bytes;
  }
  const result = new Uint8Array(length);
  result.set(bytes.subarray(0, Math.min(length, bytes.length)));
  return result;
}

export type Ipv4Octets = [number, number, number, number];

/** Turn four form strings into octets, clamping invalid values to 0-255. */
export function toIpv4Octets(values: readonly string[]): Ipv4Octets {
  return [
    toClampedInteger(values[0] ?? '', 0, 255, 0),
    toClampedInteger(values[1] ?? '', 0, 255, 0),
    toClampedInteger(values[2] ?? '', 0, 255, 0),
    toClampedInteger(values[3] ?? '', 0, 255, 0),
  ];
}

/** Validate four octet form inputs. */
export function validateIpv4OctetGroup(octets: readonly string[], label: string): string | null {
  if (octets.length !== 4) {
    return `${label} must have four octets.`;
  }

  for (let index = 0; index < 4; index += 1) {
    const raw = octets[index] ?? '';
    if (raw.trim() === '') {
      return `${label}: octet ${index + 1} is required.`;
    }
    const value = parseIntegerText(raw);
    if (value === null) {
      return `${label}: octet ${index + 1} must be a whole number.`;
    }
    if (value < 0 || value > 255) {
      return `${label}: octet ${index + 1} must be between 0 and 255.`;
    }
  }

  return null;
}

export function parseIpv4Address(raw: string): Ipv4Octets | null {
  const parts = raw.trim().split('.');
  if (parts.length !== 4) {
    return null;
  }

  const values: number[] = [];
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) {
      return null;
    }
    const value = Number(part);
    if (value > 255) {
      return null;
    }
    values.push(value);
  }

  const [a, b, c, d] = values;
  return [a ?? 0, b ?? 0, c ?? 0, d ?? 0];
}

export function formatIpv4Address(octets: readonly number[]): string {
  return octets.map((octet) => clampInteger(octet, 0, 255)).join('.');
}

export function validateIpv4Address(raw: string, label = 'IPv4 address'): string | null {
  const text = raw.trim();
  if (text === '') {
    return `${label} is required.`;
  }

  const parts = text.split('.');
  if (parts.length !== 4) {
    return `${label} must have four octets (for example 192.168.0.1).`;
  }

  for (let index = 0; index < parts.length; index += 1) {
    const part = parts[index] ?? '';
    if (!/^\d{1,3}$/.test(part)) {
      return `${label}: octet ${index + 1} must be a number from 0 to 255.`;
    }
    if (Number(part) > 255) {
      return `${label}: octet ${index + 1} must be between 0 and 255.`;
    }
  }

  return null;
}

export type Ipv6Hextets = [number, number, number, number, number, number, number, number];

/**
 * Parse an IPv6 address, including "::" compression. Embedded IPv4 notation
 * and zone identifiers are intentionally not supported.
 */
export function parseIpv6Address(raw: string): Ipv6Hextets | null {
  const text = raw.trim();
  if (text === '' || text.includes('%')) {
    return null;
  }

  const firstDoubleColon = text.indexOf('::');
  if (firstDoubleColon !== -1 && text.indexOf('::', firstDoubleColon + 2) !== -1) {
    return null;
  }

  const parseGroups = (part: string): number[] | null => {
    if (part === '') {
      return [];
    }

    const groups = part.split(':');
    const values: number[] = [];
    for (const group of groups) {
      if (!/^[0-9a-fA-F]{1,4}$/.test(group)) {
        return null;
      }
      values.push(Number.parseInt(group, 16));
    }
    return values;
  };

  let values: number[];

  if (firstDoubleColon !== -1) {
    const left = parseGroups(text.slice(0, firstDoubleColon));
    const right = parseGroups(text.slice(firstDoubleColon + 2));
    if (left === null || right === null) {
      return null;
    }
    if (left.length + right.length >= 8) {
      return null;
    }
    const zeros = new Array<number>(8 - left.length - right.length).fill(0);
    values = [...left, ...zeros, ...right];
  } else {
    const groups = parseGroups(text);
    if (groups === null || groups.length !== 8) {
      return null;
    }
    values = groups;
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

/** Full, lowercase, eight-hextet representation (e.g. 2001:0db8:...:0001). */
export function formatIpv6Address(hextets: readonly number[]): string {
  const parts: string[] = [];
  for (let index = 0; index < 8; index += 1) {
    parts.push(clampInteger(hextets[index] ?? 0, 0, 0xffff).toString(16).padStart(4, '0'));
  }
  return parts.join(':');
}

export function validateIpv6Address(raw: string, label = 'IPv6 address'): string | null {
  if (raw.trim() === '') {
    return `${label} is required.`;
  }
  if (parseIpv6Address(raw) === null) {
    return `${label} is not a valid IPv6 address. Use up to eight hex hextets and at most one "::".`;
  }
  return null;
}

export function normalizeIpv6Hextets(values: readonly number[] | undefined): Ipv6Hextets {
  return [
    clampInteger(values?.[0] ?? 0, 0, 0xffff),
    clampInteger(values?.[1] ?? 0, 0, 0xffff),
    clampInteger(values?.[2] ?? 0, 0, 0xffff),
    clampInteger(values?.[3] ?? 0, 0, 0xffff),
    clampInteger(values?.[4] ?? 0, 0, 0xffff),
    clampInteger(values?.[5] ?? 0, 0, 0xffff),
    clampInteger(values?.[6] ?? 0, 0, 0xffff),
    clampInteger(values?.[7] ?? 0, 0, 0xffff),
  ];
}
