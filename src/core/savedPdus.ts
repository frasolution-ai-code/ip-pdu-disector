import { parseHexBytes } from './fields';

export const SAVED_PDU_STORAGE_KEY = 'ip-pdu-builder.saved-pdus.v1';
export const SAVED_PDU_STORE_VERSION = 1;
export const MAX_SAVED_PDU_NAME = 120;
export const MAX_SAVED_PDU_FLAVOR = 1200;

export type SavedPduFamily = 'ipv4' | 'ipv6';

export interface SavedPdu {
  id: string;
  name: string;
  /** Free-form note shown in the gallery and save dialog. */
  flavor: string;
  family: SavedPduFamily;
  /** Compact uppercase hex (no spaces), kept small enough for localStorage. */
  bytesHex: string;
  createdAt: string;
  updatedAt: string;
}

export interface SavedPduDraft {
  name: string;
  flavor: string;
  family: SavedPduFamily;
  bytes: Uint8Array;
}

/** Minimal storage surface so the same helpers work in tests and in a browser. */
export interface SavedPduStorage {
  getItem(key: string): string | null;
  setItem(key: string, value: string): void;
}

export interface SavedPduLoadResult {
  pdus: SavedPdu[];
  error: string | null;
}

interface SavedPduStoreFile {
  version: number;
  pdus: SavedPdu[];
}

function getBrowserStorage(): SavedPduStorage | null {
  try {
    if (typeof window === 'undefined') {
      return null;
    }
    return window.localStorage;
  } catch {
    return null;
  }
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function parseIsoDate(value: unknown): string | null {
  if (typeof value !== 'string') {
    return null;
  }
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? null : date.toISOString();
}

/** Compact uppercase wire hex: "45000014...". */
export function bytesToSavedHex(bytes: Uint8Array): string {
  let hex = '';
  for (const byte of bytes) {
    hex += byte.toString(16).toUpperCase().padStart(2, '0');
  }
  return hex;
}

export function savedPduToBytes(saved: Pick<SavedPdu, 'bytesHex'>): Uint8Array | null {
  const parsed = parseHexBytes(saved.bytesHex, undefined, 'Saved PDU');
  return parsed.error === null && parsed.bytes.length > 0 ? parsed.bytes : null;
}

function sanitizeSavedPdu(value: unknown): SavedPdu | null {
  if (!isRecord(value)) {
    return null;
  }

  const id = typeof value.id === 'string' ? value.id.trim() : '';
  const name = typeof value.name === 'string' ? value.name.trim() : '';
  const flavor = typeof value.flavor === 'string' ? value.flavor.trim() : '';
  const family =
    value.family === 'ipv4' || value.family === 'ipv6' ? value.family : null;
  const bytesHex =
    typeof value.bytesHex === 'string' ? value.bytesHex.replace(/\s+/g, '') : '';

  if (id === '' || name === '' || family === null) {
    return null;
  }
  if (bytesHex.length === 0 || bytesHex.length % 2 !== 0 || !/^[0-9a-f]+$/i.test(bytesHex)) {
    return null;
  }

  const version = Number.parseInt(bytesHex.slice(0, 2), 16) >>> 4;
  if ((family === 'ipv4' && version !== 4) || (family === 'ipv6' && version !== 6)) {
    return null;
  }

  const createdAt = parseIsoDate(value.createdAt) ?? new Date(0).toISOString();
  const updatedAt = parseIsoDate(value.updatedAt) ?? createdAt;

  return {
    id,
    name: name.slice(0, MAX_SAVED_PDU_NAME),
    flavor: flavor.slice(0, MAX_SAVED_PDU_FLAVOR),
    family,
    bytesHex: bytesHex.toUpperCase(),
    createdAt,
    updatedAt,
  };
}

/** Parse the JSON payload stored in localStorage, dropping individual bad entries. */
export function parseSavedPduStorage(raw: string): SavedPduLoadResult {
  let data: unknown;
  try {
    data = JSON.parse(raw);
  } catch {
    return {
      pdus: [],
      error:
        'Saved PDU data in this browser is not valid JSON. The damaged value was ignored.',
    };
  }

  if (!isRecord(data) || !Array.isArray(data.pdus)) {
    return {
      pdus: [],
      error:
        'Saved PDU data in this browser has an unexpected shape. The damaged value was ignored.',
    };
  }

  const pdus: SavedPdu[] = [];
  const seen = new Set<string>();
  for (const entry of data.pdus) {
    const sanitized = sanitizeSavedPdu(entry);
    if (sanitized !== null && !seen.has(sanitized.id)) {
      seen.add(sanitized.id);
      pdus.push(sanitized);
    }
  }

  const dropped = data.pdus.length - pdus.length;
  return {
    pdus,
    error:
      dropped > 0
        ? `Ignored ${dropped} damaged saved PDU ${dropped === 1 ? 'entry' : 'entries'}.`
        : null,
  };
}

export function serializeSavedPdus(pdus: readonly SavedPdu[]): string {
  const file: SavedPduStoreFile = {
    version: SAVED_PDU_STORE_VERSION,
    pdus: [...pdus],
  };
  return JSON.stringify(file);
}

export function loadSavedPdus(
  storage: SavedPduStorage | null = getBrowserStorage(),
): SavedPduLoadResult {
  if (storage === null) {
    return {
      pdus: [],
      error:
        'This browser does not expose local storage, so saved PDUs cannot be loaded.',
    };
  }

  let raw: string | null;
  try {
    raw = storage.getItem(SAVED_PDU_STORAGE_KEY);
  } catch {
    return {
      pdus: [],
      error: 'Saved PDUs could not be read from this browser storage.',
    };
  }

  if (raw === null) {
    return { pdus: [], error: null };
  }

  return parseSavedPduStorage(raw);
}

export type SavedPduWriteResult = { ok: true } | { ok: false; message: string };

export function persistSavedPdus(
  pdus: readonly SavedPdu[],
  storage: SavedPduStorage | null = getBrowserStorage(),
): SavedPduWriteResult {
  if (storage === null) {
    return {
      ok: false,
      message:
        'This browser does not expose local storage, so the PDU could not be saved.',
    };
  }

  try {
    storage.setItem(SAVED_PDU_STORAGE_KEY, serializeSavedPdus(pdus));
    return { ok: true };
  } catch {
    return {
      ok: false,
      message:
        'The saved PDU could not be written to browser storage. Storage may be full or disabled; remove a saved PDU and try again.',
    };
  }
}

function newSavedPduId(): string {
  if (typeof crypto !== 'undefined' && typeof crypto.randomUUID === 'function') {
    return crypto.randomUUID();
  }
  return `pdu-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 10)}`;
}

export function createSavedPdu(
  draft: SavedPduDraft,
  now: Date = new Date(),
): SavedPdu {
  const timestamp = now.toISOString();
  return {
    id: newSavedPduId(),
    name: draft.name.trim().slice(0, MAX_SAVED_PDU_NAME),
    flavor: draft.flavor.trim().slice(0, MAX_SAVED_PDU_FLAVOR),
    family: draft.family,
    bytesHex: bytesToSavedHex(draft.bytes),
    createdAt: timestamp,
    updatedAt: timestamp,
  };
}

export function updateSavedPdu(
  existing: SavedPdu,
  draft: SavedPduDraft,
  now: Date = new Date(),
): SavedPdu {
  return {
    ...existing,
    name: draft.name.trim().slice(0, MAX_SAVED_PDU_NAME),
    flavor: draft.flavor.trim().slice(0, MAX_SAVED_PDU_FLAVOR),
    family: draft.family,
    bytesHex: bytesToSavedHex(draft.bytes),
    updatedAt: now.toISOString(),
  };
}
