import { useEffect, useRef, useState } from 'react';
import { bytesToHexDump, bytesToHexStream, bytesToJavaArrayString } from '../core/hex';

async function copyText(text: string): Promise<boolean> {
  try {
    if (navigator.clipboard?.writeText) {
      await navigator.clipboard.writeText(text);
      return true;
    }
  } catch {
    // Fall through to the legacy path below.
  }

  try {
    const area = document.createElement('textarea');
    area.value = text;
    area.setAttribute('readonly', '');
    area.style.position = 'fixed';
    area.style.opacity = '0';
    document.body.appendChild(area);
    area.select();
    const copied = document.execCommand('copy');
    area.remove();
    return copied;
  } catch {
    return false;
  }
}

interface CopyButtonProps {
  text: string;
  label: string;
  small?: boolean;
}

export function CopyButton({ text, label, small = false }: CopyButtonProps) {
  const [status, setStatus] = useState<'idle' | 'copied' | 'error'>('idle');
  const timeout = useRef<number | undefined>(undefined);

  useEffect(() => {
    return () => {
      if (timeout.current !== undefined) {
        window.clearTimeout(timeout.current);
      }
    };
  }, []);

  const handleCopy = async () => {
    const copied = await copyText(text);
    setStatus(copied ? 'copied' : 'error');

    if (timeout.current !== undefined) {
      window.clearTimeout(timeout.current);
    }
    timeout.current = window.setTimeout(() => setStatus('idle'), 1600);
  };

  return (
    <button
      type="button"
      className={`btn btn--secondary${small ? ' btn--small' : ''}`}
      onClick={handleCopy}
    >
      {status === 'copied' ? 'Copied!' : status === 'error' ? 'Copy failed' : label}
    </button>
  );
}

function downloadBinary(bytes: Uint8Array, fileName: string): void {
  const copy = new Uint8Array(bytes);
  const blob = new Blob([copy], { type: 'application/octet-stream' });
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement('a');

  anchor.href = url;
  anchor.download = fileName;
  document.body.appendChild(anchor);
  anchor.click();
  anchor.remove();

  window.setTimeout(() => URL.revokeObjectURL(url), 1000);
}

export interface HexPreviewProps {
  bytes: Uint8Array;
  fileName: string;
  hasErrors: boolean;
  /** Semantic problems that are not caused by highlighted field values. */
  errors?: string[];
  warnings?: string[];
}

export function HexPreview({
  bytes,
  fileName,
  hasErrors,
  errors = [],
  warnings = [],
}: HexPreviewProps) {
  const hexStream = bytesToHexStream(bytes);
  const hexDump = bytesToHexDump(bytes);
  const javaArray = bytesToJavaArrayString(bytes);

  return (
    <section className="preview" aria-label="Generated PDU preview">
      <div className="preview__heading">
        <div>
          <h2>Hex preview</h2>
          <p className="meta">
            {bytes.length} bytes. Updates live as you edit the PDU.
          </p>
        </div>
      </div>

      {errors.map((error) => (
        <p className="notice notice--error" role="alert" key={error}>
          {error}
        </p>
      ))}

      {hasErrors ? (
        <p className="notice notice--warn" role="status">
          Some fields are invalid. The preview below uses corrected values; fix the
          highlighted fields to make the output exact.
        </p>
      ) : null}

      {warnings.map((warning) => (
        <p className="notice notice--info" role="status" key={warning}>
          {warning}
        </p>
      ))}

      <div className="panel">
        <div className="panel__head">
          <h3>Hex stream</h3>
          <CopyButton text={hexStream} label="Copy" small />
        </div>
        <pre className="code code--stream">{hexStream}</pre>
      </div>

      <div className="panel">
        <div className="panel__head">
          <h3>Hex dump</h3>
          <CopyButton text={hexDump} label="Copy" small />
        </div>
        <pre className="code">{hexDump}</pre>
      </div>

      <div className="panel">
        <div className="panel__head">
          <h3>Java byte array</h3>
          <CopyButton text={javaArray} label="Copy" small />
        </div>
        <pre className="code">{javaArray}</pre>
      </div>

      <div className="preview__actions">
        <CopyButton text={hexStream} label="Copy hex stream" />
        <CopyButton text={javaArray} label="Copy Java array" />
        <button
          type="button"
          className="btn"
          onClick={() => downloadBinary(bytes, fileName)}
        >
          Export binary (.bin)
        </button>
      </div>
    </section>
  );
}
