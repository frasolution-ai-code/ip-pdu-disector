import { useEffect, useRef, useState } from 'react';
import type { FormEvent } from 'react';
import { bytesToHexStream } from '../core/hex';
import {
  MAX_SAVED_PDU_FLAVOR,
  MAX_SAVED_PDU_NAME,
  type SavedPdu,
  type SavedPduFamily,
} from '../core/savedPdus';
import { Field } from './Field';
import { CopyButton } from './HexPreview';
import { useDialogBehavior } from './useDialogBehavior';

const PREVIEW_BYTES = 320;

export const OVERWRITE_CONFIRMATION = 'overwriting PDU';

export interface SavePduInput {
  name: string;
  flavor: string;
  family: SavedPduFamily;
  bytes: Uint8Array;
  /** null means save as a new PDU. */
  overwriteId: string | null;
}

export type SavePduResult =
  | { ok: true; saved: SavedPdu }
  | { ok: false; message: string };

export interface SavePduDialogProps {
  open: boolean;
  family: SavedPduFamily;
  bytes: Uint8Array | null;
  hasErrors: boolean;
  savedPdus: readonly SavedPdu[];
  /** Pre-selects the PDU loaded from the gallery so it can be overwritten. */
  preferredTargetId: string | null;
  onClose: () => void;
  onSave: (input: SavePduInput) => SavePduResult;
}

function matchesOverwritePhrase(value: string): boolean {
  return value.trim().replace(/\s+/g, ' ').toLowerCase() === 'overwriting pdu';
}

/**
 * Name, flavor text and an always-visible hex preview for the current builder
 * PDU. Saving over an existing entry requires typing a confirmation phrase, so
 * an accidental click cannot replace saved work.
 */
export function SavePduDialog({
  open,
  family,
  bytes,
  hasErrors,
  savedPdus,
  preferredTargetId,
  onClose,
  onSave,
}: SavePduDialogProps) {
  const [targetId, setTargetId] = useState('new');
  const [name, setName] = useState('');
  const [flavor, setFlavor] = useState('');
  const [confirmText, setConfirmText] = useState('');
  const [error, setError] = useState<string | null>(null);
  const nameRef = useRef<HTMLInputElement>(null);
  const dialogRef = useDialogBehavior(open, onClose, nameRef);
  const familyLabel = family === 'ipv4' ? 'IPv4' : 'IPv6';
  const targets = savedPdus.filter((saved) => saved.family === family);
  const target =
    targetId === 'new' ? undefined : targets.find((saved) => saved.id === targetId);
  const isOverwrite = target !== undefined;
  const confirmMatches = matchesOverwritePhrase(confirmText);
  const canSubmit = bytes !== null && (!isOverwrite || confirmMatches);

  useEffect(() => {
    if (!open) {
      return;
    }

    const preferred =
      preferredTargetId === null
        ? undefined
        : targets.find((saved) => saved.id === preferredTargetId);
    setTargetId(preferred?.id ?? 'new');
    setName(preferred?.name ?? '');
    setFlavor(preferred?.flavor ?? '');
    setConfirmText('');
    setError(null);
    // Reset only when the dialog opens (or the guided target changes). Editing
    // the fields must not re-run this effect.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [open, preferredTargetId, family]);

  useEffect(() => {
    if (targetId !== 'new' && target === undefined) {
      setTargetId('new');
      setConfirmText('');
    }
  }, [target, targetId]);

  if (!open) {
    return null;
  }

  const truncated = bytes !== null && bytes.length > PREVIEW_BYTES;
  const previewBytes =
    bytes === null
      ? null
      : truncated
        ? bytes.subarray(0, PREVIEW_BYTES)
        : bytes;

  function handleTargetChange(nextId: string) {
    setTargetId(nextId);
    setConfirmText('');
    setError(null);

    const nextTarget =
      nextId === 'new'
        ? undefined
        : targets.find((saved) => saved.id === nextId);
    if (nextTarget !== undefined) {
      setName(nextTarget.name);
      setFlavor(nextTarget.flavor);
    }
  }

  function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (bytes === null) {
      setError('There is no current PDU to save.');
      return;
    }
    if (name.trim() === '') {
      setError('Give the PDU a name before saving.');
      nameRef.current?.focus();
      return;
    }
    if (isOverwrite && !confirmMatches) {
      setError(`Type “${OVERWRITE_CONFIRMATION}” to confirm the overwrite.`);
      return;
    }

    const result = onSave({
      name: name.trim(),
      flavor: flavor.trim(),
      family,
      bytes,
      overwriteId: isOverwrite && target !== undefined ? target.id : null,
    });
    if (!result.ok) {
      setError(result.message);
      return;
    }
    onClose();
  }

  return (
    <div
      className="gallery-overlay"
      onMouseDown={(event) => {
        if (event.target === event.currentTarget) {
          onClose();
        }
      }}
    >
      <div
        className="save-pdu"
        role="dialog"
        aria-modal="true"
        aria-labelledby="save-pdu-title"
        aria-describedby="save-pdu-description"
        ref={dialogRef}
      >
        <div className="save-pdu__head">
          <div>
            <p className="eyebrow">Your library</p>
            <h2 id="save-pdu-title">Save current PDU</h2>
            <p className="save-pdu__lede" id="save-pdu-description">
              Keep this {familyLabel} packet in this browser so it is waiting in the PDU
              gallery next time. The hex view below is exactly what will be stored.
            </p>
          </div>
          <button
            type="button"
            className="icon-btn gallery__close"
            aria-label="Close save PDU dialog"
            onClick={onClose}
          >
            &times;
          </button>
        </div>

        <form className="save-pdu__body" onSubmit={handleSubmit}>
          <div className="save-pdu__fields">
            <Field
              id="save-pdu-name"
              label="PDU name"
              help="A short label shown in the gallery list."
            >
              <input
                id="save-pdu-name"
                ref={nameRef}
                type="text"
                value={name}
                maxLength={MAX_SAVED_PDU_NAME}
                autoComplete="off"
                required
                placeholder="e.g. IPv6 fragment + AH test case"
                onChange={(event) => {
                  setName(event.target.value);
                  if (error !== null) {
                    setError(null);
                  }
                }}
              />
            </Field>

            <Field
              id="save-pdu-flavor"
              label="Flavor text"
              help="Optional notes: why this packet exists, what it tests or where it came from."
            >
              <textarea
                id="save-pdu-flavor"
                rows={3}
                value={flavor}
                maxLength={MAX_SAVED_PDU_FLAVOR}
                placeholder="Explain the edge case or the scenario this PDU is for."
                onChange={(event) => setFlavor(event.target.value)}
              />
            </Field>

            {targets.length > 0 ? (
              <Field
                id="save-pdu-target"
                label="Save as"
                help="Choose New PDU, or pick an existing saved PDU to replace."
              >
                <select
                  id="save-pdu-target"
                  value={targetId}
                  onChange={(event) => handleTargetChange(event.target.value)}
                >
                  <option value="new">New PDU</option>
                  {targets.map((saved) => (
                    <option key={saved.id} value={saved.id}>
                      Overwrite: {saved.name}
                    </option>
                  ))}
                </select>
              </Field>
            ) : null}
          </div>

          {isOverwrite ? (
            <div className="save-pdu__overwrite">
              <p className="notice notice--warn">
                Overwriting <strong>{target.name}</strong> replaces its saved bytes, name
                and flavor text. This cannot be undone.
              </p>
              <Field
                id="save-pdu-confirm"
                label="Type the confirmation phrase"
                help={
                  <>
                    Type <code>{OVERWRITE_CONFIRMATION}</code> to enable the overwrite
                    button.
                  </>
                }
              >
                <input
                  id="save-pdu-confirm"
                  type="text"
                  value={confirmText}
                  autoComplete="off"
                  spellCheck={false}
                  autoCapitalize="none"
                  placeholder={OVERWRITE_CONFIRMATION}
                  onChange={(event) => setConfirmText(event.target.value)}
                />
              </Field>
              <p className="meta" role="status">
                {confirmMatches
                  ? 'Confirmation phrase matches. Overwriting is enabled.'
                  : 'The overwrite button stays disabled until the phrase matches.'}
              </p>
            </div>
          ) : null}

          <div className="panel save-pdu__preview">
            <div className="panel__head">
              <h3>Hex stream</h3>
              {bytes !== null ? (
                <CopyButton text={bytesToHexStream(bytes)} label="Copy" small />
              ) : null}
            </div>
            <pre className="code code--stream">
              {previewBytes === null ? '' : bytesToHexStream(previewBytes)}
            </pre>
            <p className="save-pdu__preview-meta">
              {bytes === null
                ? 'No current PDU bytes are available.'
                : `${familyLabel} · ${bytes.length.toLocaleString()} bytes`}
              {truncated && bytes !== null
                ? ` · showing the first ${PREVIEW_BYTES}. Copy uses the complete packet.`
                : ''}
            </p>
            {hasErrors ? (
              <p className="notice notice--warn" role="status">
                Some fields are invalid. The preview uses corrected values; these are the
                bytes that will be saved.
              </p>
            ) : null}
          </div>

          {error !== null ? (
            <p className="notice notice--error" role="alert">
              {error}
            </p>
          ) : null}

          <div className="save-pdu__actions">
            <button type="submit" className="btn" disabled={!canSubmit}>
              {isOverwrite ? 'Overwrite PDU' : 'Save PDU'}
            </button>
            <button type="button" className="btn btn--secondary" onClick={onClose}>
              Cancel
            </button>
            <span className="meta">
              Stored only in this browser. Clearing site data removes saved PDUs.
            </span>
          </div>
        </form>
      </div>
    </div>
  );
}
