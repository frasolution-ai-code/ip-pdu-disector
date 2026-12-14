import { useEffect, useRef, useState } from 'react';
import type { KeyboardEvent as ReactKeyboardEvent } from 'react';
import { bytesToHexStream } from '../core/hex';
import {
  getPduGalleryEthernetInfo,
  PDU_GALLERY_CASES,
  type PduGalleryCase,
} from '../core/pduGallery';
import { savedPduToBytes, type SavedPdu } from '../core/savedPdus';
import { CopyButton } from './HexPreview';
import { useDialogBehavior } from './useDialogBehavior';

const PREVIEW_BYTES = 320;

type GallerySelection =
  | { kind: 'case'; id: string }
  | { kind: 'saved'; id: string };

const DEFAULT_CASE: GallerySelection = {
  kind: 'case',
  id: PDU_GALLERY_CASES[0]?.id ?? '',
};

const FAMILIES = [
  {
    id: 'ipv4' as const,
    label: 'IPv4 cases',
    cases: PDU_GALLERY_CASES.filter((pduCase) => pduCase.family === 'ipv4'),
  },
  {
    id: 'ipv6' as const,
    label: 'IPv6 cases',
    cases: PDU_GALLERY_CASES.filter((pduCase) => pduCase.family === 'ipv6'),
  },
];

function galleryItemId(selection: GallerySelection): string {
  return `gallery-item-${selection.kind}-${selection.id}`;
}

function sortSavedPdus(pdus: readonly SavedPdu[]): SavedPdu[] {
  return [...pdus].sort((left, right) => right.updatedAt.localeCompare(left.updatedAt));
}

function formatSavedDate(iso: string): string {
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) {
    return 'Unknown';
  }
  return date.toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'short' });
}

export type SavedPduDeleteResult = { ok: true } | { ok: false; message: string };

export interface PduGalleryProps {
  open: boolean;
  onClose: () => void;
  savedPdus: readonly SavedPdu[];
  onLoadCase: (pduCase: PduGalleryCase) => void;
  onLoadSaved: (saved: SavedPdu) => void;
  onDeleteSaved: (saved: SavedPdu) => SavedPduDeleteResult;
}

/**
 * Modal library of prebuilt edge cases plus the user's own saved PDUs. The
 * left pane lists both groups and the right pane previews the exact wire bytes
 * before loading them into the matching builder.
 */
export function PduGallery({
  open,
  onClose,
  savedPdus,
  onLoadCase,
  onLoadSaved,
  onDeleteSaved,
}: PduGalleryProps) {
  const [selection, setSelection] = useState<GallerySelection>(DEFAULT_CASE);
  const [deleteTargetId, setDeleteTargetId] = useState<string | null>(null);
  const [deleteError, setDeleteError] = useState<string | null>(null);
  const closeButtonRef = useRef<HTMLButtonElement>(null);
  const dialogRef = useDialogBehavior(open, onClose, closeButtonRef);

  const sortedSaved = sortSavedPdus(savedPdus);
  const orderedSelections: GallerySelection[] = [
    ...sortedSaved.map((saved) => ({ kind: 'saved' as const, id: saved.id })),
    ...PDU_GALLERY_CASES.map((pduCase) => ({ kind: 'case' as const, id: pduCase.id })),
  ];

  useEffect(() => {
    setDeleteTargetId(null);
    setDeleteError(null);
  }, [open, selection.kind, selection.id]);

  useEffect(() => {
    if (selection.kind !== 'saved') {
      return;
    }
    if (sortedSaved.some((saved) => saved.id === selection.id)) {
      return;
    }
    const fallback = sortedSaved[0]
      ? { kind: 'saved' as const, id: sortedSaved[0].id }
      : DEFAULT_CASE;
    setSelection(fallback);
  }, [selection, sortedSaved]);

  if (!open) {
    return null;
  }

  let selectedSaved =
    selection.kind === 'saved'
      ? sortedSaved.find((saved) => saved.id === selection.id)
      : undefined;
  let selectedCase =
    selection.kind === 'case'
      ? PDU_GALLERY_CASES.find((pduCase) => pduCase.id === selection.id)
      : undefined;

  if (selection.kind === 'saved' && selectedSaved === undefined) {
    selectedSaved = sortedSaved[0];
    if (selectedSaved === undefined) {
      selectedCase = PDU_GALLERY_CASES[0];
    }
  }
  if (selection.kind === 'case' && selectedCase === undefined) {
    selectedCase = PDU_GALLERY_CASES[0];
  }

  if (selectedSaved === undefined && selectedCase === undefined) {
    return null;
  }

  const activeSelection: GallerySelection | null =
    selectedSaved !== undefined
      ? { kind: 'saved', id: selectedSaved.id }
      : selectedCase !== undefined
        ? { kind: 'case', id: selectedCase.id }
        : null;

  const selectedEthernet =
    selectedCase !== undefined ? getPduGalleryEthernetInfo(selectedCase) : null;
  const selectedBytes =
    selectedSaved !== undefined
      ? savedPduToBytes(selectedSaved)
      : selectedEthernet?.dataField ?? selectedCase?.bytes ?? null;
  const selectedFamily = selectedSaved?.family ?? selectedCase?.family ?? 'ipv4';
  const familyLabel = selectedFamily === 'ipv4' ? 'IPv4' : 'IPv6';
  const selectedName = selectedSaved?.name ?? selectedCase?.name ?? 'PDU';
  const selectedDescription =
    selectedSaved !== undefined
      ? selectedSaved.flavor || 'No flavor text was added to this saved PDU.'
      : selectedCase?.description ?? '';

  const invalid =
    selectedSaved !== undefined
      ? selectedBytes === null
      : selectedCase?.invalidByDesign === true;
  const shownPadding = selectedEthernet?.shownPaddingBytes ?? 0;
  const paddingRfc =
    selectedEthernet?.rfc ?? (selectedFamily === 'ipv4' ? 'RFC 894' : 'RFC 2464');
  const badgeText =
    selectedSaved !== undefined
      ? selectedBytes === null
        ? 'Damaged entry'
        : `${selectedBytes.length.toLocaleString()} bytes`
      : selectedCase?.invalidByDesign
        ? 'Invalid by design'
        : shownPadding > 0 && selectedBytes !== null
          ? `${selectedBytes.length.toLocaleString()} bytes (${selectedCase?.bytes.length.toLocaleString() ?? 0} IP + ${shownPadding} pad)`
          : `${selectedCase?.bytes.length.toLocaleString() ?? 0} bytes`;

  const truncated = selectedBytes !== null && selectedBytes.length > PREVIEW_BYTES;
  const previewBytes =
    selectedBytes === null
      ? null
      : truncated
        ? selectedBytes.subarray(0, PREVIEW_BYTES)
        : selectedBytes;

  function handleListKeyDown(
    event: ReactKeyboardEvent<HTMLButtonElement>,
    current: GallerySelection,
  ) {
    if (event.key !== 'ArrowDown' && event.key !== 'ArrowUp') {
      return;
    }

    event.preventDefault();
    const index = orderedSelections.findIndex(
      (entry) => entry.kind === current.kind && entry.id === current.id,
    );
    const offset = event.key === 'ArrowDown' ? 1 : -1;
    const next =
      orderedSelections[
        (index + offset + orderedSelections.length) % orderedSelections.length
      ];
    if (next === undefined) {
      return;
    }

    setSelection(next);
    document.getElementById(galleryItemId(next))?.focus();
  }

  function handleConfirmDelete(saved: SavedPdu) {
    const result = onDeleteSaved(saved);
    if (!result.ok) {
      setDeleteError(result.message);
      return;
    }

    const remaining = sortedSaved.filter((entry) => entry.id !== saved.id);
    const next: GallerySelection = remaining[0]
      ? { kind: 'saved', id: remaining[0].id }
      : DEFAULT_CASE;
    setSelection(next);
    setDeleteTargetId(null);
    setDeleteError(null);
    window.setTimeout(() => {
      document.getElementById(galleryItemId(next))?.focus();
    }, 0);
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
        className="gallery"
        role="dialog"
        aria-modal="true"
        aria-labelledby="gallery-title"
        aria-describedby="gallery-description"
        ref={dialogRef}
      >
        <div className="gallery__head">
          <div>
            <p className="eyebrow">Packet library</p>
            <h2 id="gallery-title">PDU gallery</h2>
            <p className="gallery__lede" id="gallery-description">
              Pick a pre-built packet or one of your saved PDUs to inspect its exact hex
              bytes, then open it in the matching builder to change any field.
            </p>
          </div>
          <button
            type="button"
            className="icon-btn gallery__close"
            aria-label="Close PDU gallery"
            onClick={onClose}
            ref={closeButtonRef}
          >
            &times;
          </button>
        </div>

        <div className="gallery__body">
          <nav className="gallery__list" aria-label="PDU gallery cases">
            <div className="gallery__group">
              <p className="gallery__group-label">
                Your PDUs{sortedSaved.length > 0 ? ` (${sortedSaved.length})` : ''}
              </p>
              {sortedSaved.length === 0 ? (
                <p className="gallery__empty">
                  Nothing saved yet. Use <strong>Save current PDU</strong> in the header
                  to keep a packet here.
                </p>
              ) : (
                sortedSaved.map((saved) => {
                  const isActive = activeSelection?.kind === 'saved' && activeSelection.id === saved.id;
                  const summary =
                    saved.flavor ||
                    `${saved.family === 'ipv4' ? 'IPv4' : 'IPv6'} · ${(
                      saved.bytesHex.length / 2
                    ).toLocaleString()} bytes`;
                  return (
                    <button
                      key={saved.id}
                      id={galleryItemId({ kind: 'saved', id: saved.id })}
                      type="button"
                      className={`gallery__item${isActive ? ' gallery__item--active' : ''}`}
                      aria-pressed={isActive}
                      onClick={() => setSelection({ kind: 'saved', id: saved.id })}
                      onKeyDown={(event) =>
                        handleListKeyDown(event, { kind: 'saved', id: saved.id })
                      }
                    >
                      <span className="gallery__item-name">
                        {saved.name}{' '}
                        <span className="gallery__item-tag">
                          {saved.family === 'ipv4' ? 'IPv4' : 'IPv6'}
                        </span>
                      </span>
                      <span className="gallery__item-summary">{summary}</span>
                    </button>
                  );
                })
              )}
            </div>

            {FAMILIES.map((family) => (
              <div key={family.id} className="gallery__group">
                <p className="gallery__group-label">{family.label}</p>
                {family.cases.map((pduCase) => {
                  const isActive =
                    activeSelection?.kind === 'case' && activeSelection.id === pduCase.id;
                  return (
                    <button
                      key={pduCase.id}
                      id={galleryItemId({ kind: 'case', id: pduCase.id })}
                      type="button"
                      className={`gallery__item${isActive ? ' gallery__item--active' : ''}`}
                      aria-pressed={isActive}
                      onClick={() => setSelection({ kind: 'case', id: pduCase.id })}
                      onKeyDown={(event) =>
                        handleListKeyDown(event, { kind: 'case', id: pduCase.id })
                      }
                    >
                      <span className="gallery__item-name">
                        {pduCase.name}{' '}
                        {pduCase.invalidByDesign ? (
                          <span className="gallery__item-flag">invalid</span>
                        ) : null}
                      </span>
                      <span className="gallery__item-summary">{pduCase.summary}</span>
                    </button>
                  );
                })}
              </div>
            ))}
          </nav>

          <div className="gallery__detail">
            <div className="gallery__detail-head">
              <div>
                <p className="gallery__eyebrow">
                  {familyLabel} {selectedSaved !== undefined ? 'saved PDU' : 'case'}
                </p>
                <h3>{selectedName}</h3>
              </div>
              <span
                className={`gallery__badge${invalid ? ' gallery__badge--invalid' : ''}`}
              >
                {badgeText}
              </span>
            </div>

            <p className="gallery__description">{selectedDescription}</p>

            {selectedCase !== undefined ? (
              <ul className="gallery__highlights">
                {selectedCase.highlights.map((highlight) => (
                  <li key={highlight}>{highlight}</li>
                ))}
              </ul>
            ) : selectedSaved !== undefined ? (
              <dl className="gallery__meta">
                <dt>Saved</dt>
                <dd>{formatSavedDate(selectedSaved.createdAt)}</dd>
                <dt>Last updated</dt>
                <dd>{formatSavedDate(selectedSaved.updatedAt)}</dd>
                <dt>Storage</dt>
                <dd>This browser only (local storage)</dd>
              </dl>
            ) : null}

            {selectedEthernet !== null ? (
              <section className="gallery__ethernet" aria-label="Ethernet framing">
                <div className="gallery__ethernet-head">
                  <p className="gallery__ethernet-title">
                    {selectedEthernet.rfc} · EtherType{' '}
                    {selectedEthernet.etherTypeLabel}
                  </p>
                  <span className="gallery__ethernet-tag">
                    {selectedEthernet.paddingBytes === 0
                      ? 'No padding needed'
                      : `${selectedEthernet.paddingBytes} octets padding`}
                  </span>
                </div>
                <p className="gallery__ethernet-note">{selectedEthernet.note}</p>
              </section>
            ) : null}

            {selectedBytes === null ? (
              <p className="notice notice--error" role="alert">
                This saved PDU does not contain valid hex bytes, so it cannot be opened.
              </p>
            ) : null}

            <div className="panel gallery__preview">
              <div className="panel__head">
                <h3>Hex stream</h3>
                {selectedBytes !== null ? (
                  <CopyButton
                    text={bytesToHexStream(selectedBytes)}
                    label="Copy"
                    small
                  />
                ) : null}
              </div>
              <pre className="code code--stream">
                {previewBytes === null ? '' : bytesToHexStream(previewBytes)}
              </pre>
              {truncated && selectedBytes !== null ? (
                <p className="gallery__preview-note">
                  Showing the first {PREVIEW_BYTES} of{' '}
                  {selectedBytes.length.toLocaleString()} bytes. Copy or open the builder
                  for the complete packet.
                </p>
              ) : null}
              {shownPadding > 0 ? (
                <p className="gallery__preview-note">
                  The preview includes {shownPadding} zero padding octets appended at the
                  end for {paddingRfc}. They are not part of the {familyLabel} datagram, so
                  Copy copies the full Ethernet data field while Open in builder loads only
                  the {selectedCase?.bytes.length.toLocaleString() ?? 0}-byte {familyLabel}{' '}
                  PDU.
                </p>
              ) : null}
            </div>

            <div className="gallery__actions">
              <button
                type="button"
                className="btn"
                disabled={selectedBytes === null}
                onClick={() => {
                  if (selectedSaved !== undefined) {
                    onLoadSaved(selectedSaved);
                  } else if (selectedCase !== undefined) {
                    onLoadCase(selectedCase);
                  }
                }}
              >
                Open in {familyLabel} builder
              </button>
              <span className="meta">
                {selectedSaved !== undefined
                  ? 'Loads your saved bytes as a starting point; every field stays editable.'
                  : shownPadding > 0
                    ? `Loads only the ${selectedCase?.bytes.length.toLocaleString() ?? 0}-byte ${familyLabel} datagram; the ${shownPadding} ${paddingRfc} padding octets stay at the Ethernet layer.`
                    : 'Loads these exact bytes as a starting point; every field stays editable.'}
              </span>
              {selectedSaved !== undefined ? (
                <button
                  type="button"
                  className="btn btn--danger-outline"
                  onClick={() => {
                    setDeleteTargetId(selectedSaved.id);
                    setDeleteError(null);
                  }}
                >
                  Delete this PDU
                </button>
              ) : null}
            </div>

            {selectedSaved !== undefined && deleteTargetId === selectedSaved.id ? (
              <div className="gallery__danger">
                <p className="notice notice--warn" role="alert">
                  Delete “{selectedSaved.name}” from this browser? This cannot be undone.
                </p>
                {deleteError !== null ? (
                  <p className="notice notice--error" role="alert">
                    {deleteError}
                  </p>
                ) : null}
                <div className="gallery__actions">
                  <button
                    type="button"
                    className="btn btn--danger"
                    autoFocus
                    onClick={() => handleConfirmDelete(selectedSaved)}
                  >
                    Delete permanently
                  </button>
                  <button
                    type="button"
                    className="btn btn--secondary"
                    onClick={() => {
                      setDeleteTargetId(null);
                      setDeleteError(null);
                    }}
                  >
                    Cancel
                  </button>
                </div>
              </div>
            ) : null}
          </div>
        </div>
      </div>
    </div>
  );
}
