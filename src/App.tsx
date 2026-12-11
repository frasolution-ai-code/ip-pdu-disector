import { useRef, useState } from 'react';
import type { KeyboardEvent } from 'react';
import { Ipv4Builder } from './components/Ipv4Builder';
import { Ipv6Builder } from './components/Ipv6Builder';
import { Ipv4Pdu } from './core/ipv4';
import { Ipv6Pdu } from './core/ipv6';
import { parseIpv6ExtensionChain } from './core/ipv6Extensions';
import { parseHexBytes } from './core/fields';

type TabId = 'ipv4' | 'ipv6';

interface ImportSeed {
  id: number;
  bytes: Uint8Array;
}

interface ImportStatus {
  tone: 'error' | 'success';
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
  const nextImportId = useRef(1);

  function handleTabKeyDown(event: KeyboardEvent<HTMLButtonElement>) {
    if (event.key !== 'ArrowLeft' && event.key !== 'ArrowRight') {
      return;
    }

    event.preventDefault();
    const nextTab: TabId = activeTab === 'ipv4' ? 'ipv6' : 'ipv4';
    setActiveTab(nextTab);
    document.getElementById(`tab-${nextTab}`)?.focus();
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

    const bytes = parsed.bytes;
    const version = (bytes[0] ?? 0) >>> 4;

    if (version === 4) {
      try {
        Ipv4Pdu.fromByteArray(bytes);
      } catch (error) {
        setImportStatus({
          tone: 'error',
          message: error instanceof Error ? error.message : String(error),
        });
        return;
      }

      setIpv4Seed({ id: nextImportId.current++, bytes });
      setActiveTab('ipv4');
      setImportStatus({
        tone: 'success',
        message: `Loaded a ${bytes.length}-byte IPv4 PDU into the IPv4 builder.`,
      });
      return;
    }

    if (version === 6) {
      try {
        Ipv6Pdu.fromByteArray(bytes);
        parseIpv6ExtensionChain(bytes);
      } catch (error) {
        setImportStatus({
          tone: 'error',
          message: error instanceof Error ? error.message : String(error),
        });
        return;
      }

      setIpv6Seed({ id: nextImportId.current++, bytes });
      setActiveTab('ipv6');
      setImportStatus({
        tone: 'success',
        message: `Loaded a ${bytes.length}-byte IPv6 PDU into the IPv6 builder.`,
      });
      return;
    }

    setImportStatus({
      tone: 'error',
      message: `The first nibble is ${version}, so this is not an IPv4 or IPv6 packet.`,
    });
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
        <p className="badge">Hand-rolled headers</p>
      </header>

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
        />
      </div>

      <footer className="app__footer">
        <p>
          Paste an existing packet above to load and edit it. The version is detected
          from the first nibble. The preview is a live PDU; use the binary export to
          inspect the bytes in any hex editor.
        </p>
      </footer>
    </div>
  );
}
