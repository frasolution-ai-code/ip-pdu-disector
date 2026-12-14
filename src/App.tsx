import { useCallback, useEffect, useRef, useState } from 'react';
import type { KeyboardEvent } from 'react';
import { Ipv4Builder } from './components/Ipv4Builder';
import { Ipv6Builder } from './components/Ipv6Builder';
import { PduGallery } from './components/PduGallery';
import {
  SavePduDialog,
  type SavePduInput,
  type SavePduResult,
} from './components/SavePduDialog';
import { Ipv4Pdu } from './core/ipv4';
import { Ipv6Pdu } from './core/ipv6';
import { parseIpv6ExtensionChain } from './core/ipv6Extensions';
import { parseHexBytes } from './core/fields';
import { getPduGalleryEthernetInfo, type PduGalleryCase } from './core/pduGallery';
import {
  createSavedPdu,
  loadSavedPdus,
  persistSavedPdus,
  SAVED_PDU_STORAGE_KEY,
  savedPduToBytes,
  updateSavedPdu,
  type SavedPdu,
  type SavedPduLoadResult,
} from './core/savedPdus';

type TabId = 'ipv4' | 'ipv6';

interface ImportSeed {
  id: number;
  bytes: Uint8Array;
}

interface ImportStatus {
  tone: 'error' | 'success';
  message: string;
}

interface CurrentPreview {
  bytes: Uint8Array;
  hasErrors: boolean;
  hex: string;
}

interface AppNotice {
  tone: 'success' | 'error';
  message: string;
}

function detectedVersion(raw: string): number | null {
  const cleaned = raw.replace(/0x/gi, '').replace(/[\s,]+/g, '');
  if (!/^[0-9a-fA-F]{2}/.test(cleaned)) {
    return null;
  }
  return Number.parseInt(cleaned.slice(0, 2), 16) >>> 4;
}

export default function App() {
  const [activeTab, setActiveTab] = useState<TabId>('ipv4');
  const [ipv4Seed, setIpv4Seed] = useState<ImportSeed | null>(null);
  const [ipv6Seed, setIpv6Seed] = useState<ImportSeed | null>(null);
  const [importText, setImportText] = useState('');
  const [importStatus, setImportStatus] = useState<ImportStatus | null>(null);
  const [galleryOpen, setGalleryOpen] = useState(false);
  const [saveOpen, setSaveOpen] = useState(false);
  const [savedState, setSavedState] = useState<SavedPduLoadResult>(() => loadSavedPdus());
  const [currentPdus, setCurrentPdus] = useState<
    Record<TabId, CurrentPreview | null>
  >({ ipv4: null, ipv6: null });
  const [loadedSavedId, setLoadedSavedId] = useState<string | null>(null);
  const [appNotice, setAppNotice] = useState<AppNotice | null>(null);
  const nextImportId = useRef(1);
  const savedPdus = savedState.pdus;

  const closeGallery = useCallback(() => setGalleryOpen(false), []);
  const closeSaveDialog = useCallback(() => setSaveOpen(false), []);

  useEffect(() => {
    if (savedState.error !== null) {
      setAppNotice({ tone: 'error', message: savedState.error });
    }
  }, [savedState.error]);

  useEffect(() => {
    function handleStorage(event: StorageEvent) {
      if (event.key !== null && event.key !== SAVED_PDU_STORAGE_KEY) {
        return;
      }
      setSavedState(loadSavedPdus());
    }

    window.addEventListener('storage', handleStorage);
    return () => window.removeEventListener('storage', handleStorage);
  }, []);

  const handlePreviewChange = useCallback(
    (family: TabId, bytes: Uint8Array, hasErrors: boolean, hex: string) => {
      setCurrentPdus((previous) => {
        const current = previous[family];
        if (
          current !== null &&
          current.hasErrors === hasErrors &&
          current.hex === hex
        ) {
          return previous;
        }
        return { ...previous, [family]: { bytes, hasErrors, hex } };
      });
    },
    [],
  );

  const handleIpv4Preview = useCallback(
    (bytes: Uint8Array, hasErrors: boolean, hex: string) =>
      handlePreviewChange('ipv4', bytes, hasErrors, hex),
    [handlePreviewChange],
  );
  const handleIpv6Preview = useCallback(
    (bytes: Uint8Array, hasErrors: boolean, hex: string) =>
      handlePreviewChange('ipv6', bytes, hasErrors, hex),
    [handlePreviewChange],
  );

  function handleTabKeyDown(event: KeyboardEvent<HTMLButtonElement>) {
    if (event.key !== 'ArrowLeft' && event.key !== 'ArrowRight') {
      return;
    }

    event.preventDefault();
    const nextTab: TabId = activeTab === 'ipv4' ? 'ipv6' : 'ipv4';
    setActiveTab(nextTab);
    document.getElementById(`tab-${nextTab}`)?.focus();
  }

  type LoadResult =
    | { ok: true; version: 4 | 6 }
    | { ok: false; message: string };

  /** Validate bytes and mount the matching builder with them. */
  function loadPduBytes(bytes: Uint8Array): LoadResult {
    const version = (bytes[0] ?? 0) >>> 4;

    if (version === 4) {
      try {
        Ipv4Pdu.fromByteArray(bytes);
      } catch (error) {
        return {
          ok: false,
          message: error instanceof Error ? error.message : String(error),
        };
      }

      setIpv4Seed({ id: nextImportId.current++, bytes });
      setActiveTab('ipv4');
      return { ok: true, version: 4 };
    }

    if (version === 6) {
      try {
        Ipv6Pdu.fromByteArray(bytes);
        parseIpv6ExtensionChain(bytes);
      } catch (error) {
        return {
          ok: false,
          message: error instanceof Error ? error.message : String(error),
        };
      }

      setIpv6Seed({ id: nextImportId.current++, bytes });
      setActiveTab('ipv6');
      return { ok: true, version: 6 };
    }

    return {
      ok: false,
      message: `The first nibble is ${version}, so this is not an IPv4 or IPv6 packet.`,
    };
  }

  function handleImport() {
    const parsed = parseHexBytes(importText, undefined, 'Imported PDU');

    if (parsed.error !== null) {
      setImportStatus({ tone: 'error', message: parsed.error });
      return;
    }
    if (parsed.bytes.length === 0) {
      setImportStatus({ tone: 'error', message: 'Paste a hex PDU before loading it.' });
      return;
    }

    const result = loadPduBytes(parsed.bytes);
    if (!result.ok) {
      setImportStatus({ tone: 'error', message: result.message });
      return;
    }

    setLoadedSavedId(null);
    setImportStatus({
      tone: 'success',
      message: `Loaded a ${parsed.bytes.length}-byte IPv${result.version} PDU into the IPv${result.version} builder.`,
    });
  }

  /** Bring the freshly mounted builder into view once React has rendered it. */
  function scrollToBuilder(version: 4 | 6) {
    window.setTimeout(() => {
      document
        .getElementById(version === 4 ? 'panel-ipv4' : 'panel-ipv6')
        ?.scrollIntoView({ block: 'start' });
    }, 0);
  }

  function handleGalleryLoad(pduCase: PduGalleryCase) {
    const result = loadPduBytes(pduCase.bytes);
    setGalleryOpen(false);

    if (!result.ok) {
      setImportStatus({
        tone: 'error',
        message: `Could not load "${pduCase.name}": ${result.message}`,
      });
      return;
    }

    setLoadedSavedId(null);
    const paddingNote =
      pduCase.linkPadding !== undefined && pduCase.linkPadding.length > 0
        ? ` ${getPduGalleryEthernetInfo(pduCase).rfc}'s ${pduCase.linkPadding.length} Ethernet padding octets are link-layer only and are not loaded into the builder.`
        : '';
    setImportStatus({
      tone: 'success',
      message: `Loaded "${pduCase.name}" (${pduCase.bytes.length} bytes) from the PDU gallery into the IPv${result.version} builder.${paddingNote}`,
    });
    scrollToBuilder(result.version);
  }

  function handleGalleryLoadSaved(saved: SavedPdu) {
    const bytes = savedPduToBytes(saved);
    if (bytes === null) {
      setGalleryOpen(false);
      setImportStatus({
        tone: 'error',
        message: `“${saved.name}” does not contain valid hex bytes and cannot be loaded.`,
      });
      return;
    }

    const result = loadPduBytes(bytes);
    setGalleryOpen(false);

    if (!result.ok) {
      setImportStatus({
        tone: 'error',
        message: `Could not load “${saved.name}”: ${result.message}`,
      });
      return;
    }

    setLoadedSavedId(saved.id);
    setImportStatus({
      tone: 'success',
      message: `Loaded saved PDU “${saved.name}” (${bytes.length} bytes) into the IPv${result.version} builder.`,
    });
    scrollToBuilder(result.version);
  }

  function handleSavePdu(input: SavePduInput): SavePduResult {
    let nextPdus: SavedPdu[];
    let saved: SavedPdu;

    if (input.overwriteId !== null) {
      const existing = savedPdus.find((entry) => entry.id === input.overwriteId);
      if (existing === undefined) {
        return {
          ok: false,
          message: 'That saved PDU no longer exists. Choose another target or save a new one.',
        };
      }
      if (existing.family !== input.family) {
        return {
          ok: false,
          message: 'The overwrite target is for the other IP version. Choose a matching PDU.',
        };
      }

      saved = updateSavedPdu(existing, input);
      nextPdus = savedPdus.map((entry) =>
        entry.id === existing.id ? saved : entry,
      );
    } else {
      saved = createSavedPdu(input);
      nextPdus = [saved, ...savedPdus];
    }

    const written = persistSavedPdus(nextPdus);
    if (!written.ok) {
      return written;
    }

    setSavedState({ pdus: nextPdus, error: null });
    setLoadedSavedId(saved.id);
    setAppNotice({
      tone: 'success',
      message:
        input.overwriteId === null
          ? `Saved “${saved.name}” to your PDU library.`
          : `Overwrote the saved PDU “${saved.name}”.`,
    });
    return { ok: true, saved };
  }

  function handleDeleteSaved(saved: SavedPdu) {
    const nextPdus = savedPdus.filter((entry) => entry.id !== saved.id);
    if (nextPdus.length === savedPdus.length) {
      return { ok: false as const, message: 'That saved PDU is already gone.' };
    }

    const written = persistSavedPdus(nextPdus);
    if (!written.ok) {
      return written;
    }

    setSavedState({ pdus: nextPdus, error: null });
    if (loadedSavedId === saved.id) {
      setLoadedSavedId(null);
    }
    setAppNotice({
      tone: 'success',
      message: `Deleted “${saved.name}” from your PDU library.`,
    });
    return { ok: true as const };
  }

  const version = detectedVersion(importText);
  const detectionLabel =
    version === 4
      ? 'Detected: IPv4'
      : version === 6
        ? 'Detected: IPv6'
        : version === null
          ? 'Detect from the first nibble'
          : `Detected version ${version} (not IPv4/IPv6)`;
  const currentPreview = currentPdus[activeTab];

  return (
    <div className="app">
      <header className="app__header">
        <div className="app__intro">
          <p className="eyebrow">Network utilities</p>
          <h1>IP PDU Builder</h1>
          <p className="lede">
            Build, inspect and export IPv4 and IPv6 headers. Everything is computed
            locally, byte by byte, without external IP parsing libraries.
          </p>
        </div>
        <div className="app__header-actions">
          <button
            type="button"
            className="btn"
            onClick={() => setSaveOpen(true)}
            disabled={currentPreview === null}
          >
            Save current PDU
          </button>
          <button
            type="button"
            className="btn btn--secondary"
            onClick={() => setGalleryOpen(true)}
          >
            PDU gallery
          </button>
          <p className="badge">Hand-rolled headers</p>
        </div>
      </header>

      {appNotice !== null ? (
        <p
          className={`notice notice--dismissable app-notice ${
            appNotice.tone === 'error' ? 'notice--error' : 'notice--info'
          }`}
          role={appNotice.tone === 'error' ? 'alert' : 'status'}
        >
          <span>{appNotice.message}</span>
          <button
            type="button"
            className="notice__dismiss"
            aria-label="Dismiss message"
            onClick={() => setAppNotice(null)}
          >
            &times;
          </button>
        </p>
      ) : null}

      <section className="card import-card" aria-labelledby="import-heading">
        <div className="card__head">
          <h2 id="import-heading">Import an existing PDU</h2>
          <span className="meta">{detectionLabel}</span>
        </div>

        <div className="import-row">
          <textarea
            id="pdu-import"
            rows={4}
            value={importText}
            spellCheck={false}
            placeholder="45 00 00 14 00 00 00 00 40 06 F9 90 C0 A8 00 01 C0 A8 00 02"
            aria-label="Existing PDU hex bytes"
            onChange={(event) => {
              setImportText(event.target.value);
              if (importStatus?.tone === 'error') {
                setImportStatus(null);
              }
            }}
          />
          <button type="button" className="btn" onClick={handleImport}>
            Load PDU
          </button>
        </div>

        {importStatus ? (
          <p
            className={`notice ${
              importStatus.tone === 'error' ? 'notice--error' : 'notice--info'
            }`}
            role={importStatus.tone === 'error' ? 'alert' : 'status'}
          >
            {importStatus.message}
          </p>
        ) : null}
      </section>

      <div className="tabs" role="tablist" aria-label="PDU version">
        <button
          type="button"
          role="tab"
          id="tab-ipv4"
          aria-selected={activeTab === 'ipv4'}
          aria-controls="panel-ipv4"
          tabIndex={activeTab === 'ipv4' ? 0 : -1}
          className="tab"
          onClick={() => setActiveTab('ipv4')}
          onKeyDown={handleTabKeyDown}
        >
          IPv4 PDU Builder
        </button>
        <button
          type="button"
          role="tab"
          id="tab-ipv6"
          aria-selected={activeTab === 'ipv6'}
          aria-controls="panel-ipv6"
          tabIndex={activeTab === 'ipv6' ? 0 : -1}
          className="tab"
          onClick={() => setActiveTab('ipv6')}
          onKeyDown={handleTabKeyDown}
        >
          IPv6 PDU Builder
        </button>
      </div>

      <div
        id="panel-ipv4"
        role="tabpanel"
        aria-labelledby="tab-ipv4"
        tabIndex={0}
        hidden={activeTab !== 'ipv4'}
      >
        <Ipv4Builder
          key={ipv4Seed === null ? 'ipv4' : `ipv4-${ipv4Seed.id}`}
          initialBytes={ipv4Seed?.bytes}
          onPreviewChange={handleIpv4Preview}
        />
      </div>

      <div
        id="panel-ipv6"
        role="tabpanel"
        aria-labelledby="tab-ipv6"
        tabIndex={0}
        hidden={activeTab !== 'ipv6'}
      >
        <Ipv6Builder
          key={ipv6Seed === null ? 'ipv6' : `ipv6-${ipv6Seed.id}`}
          initialBytes={ipv6Seed?.bytes}
          onPreviewChange={handleIpv6Preview}
        />
      </div>

      <footer className="app__footer">
        <p>
          Paste an existing packet above to load and edit it, or open the PDU gallery for
          prebuilt edge cases and your own saved packets. Saved PDUs live only in this
          browser; clearing site data removes them. The preview is a live PDU; use the
          binary export to inspect the bytes in any hex editor.
        </p>
      </footer>

      <PduGallery
        open={galleryOpen}
        onClose={closeGallery}
        savedPdus={savedPdus}
        onLoadCase={handleGalleryLoad}
        onLoadSaved={handleGalleryLoadSaved}
        onDeleteSaved={handleDeleteSaved}
      />

      <SavePduDialog
        open={saveOpen}
        family={activeTab}
        bytes={currentPreview?.bytes ?? null}
        hasErrors={currentPreview?.hasErrors ?? false}
        savedPdus={savedPdus}
        preferredTargetId={loadedSavedId}
        onClose={closeSaveDialog}
        onSave={handleSavePdu}
      />
    </div>
  );
}
