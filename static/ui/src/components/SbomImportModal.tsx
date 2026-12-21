import React, { useEffect, useRef, useState } from 'react';
import {
  buildSampleCycloneDxSbomJson,
  downloadSampleCycloneDxSbom,
  inspectClientCycloneDxSummary,
  MAX_SBOM_UPLOAD_BYTES,
  SAMPLE_SBOM_FILENAME,
  validateClientCycloneDxJson,
} from '../utils/sbomImport';
export type { ClientCycloneDxSummary } from '../utils/sbomImport';
export {
  buildSampleCycloneDxSbomJson,
  downloadSampleCycloneDxSbom,
  inspectClientCycloneDxSummary,
  MAX_SBOM_UPLOAD_BYTES,
  SAMPLE_SBOM_FILENAME,
  validateClientCycloneDxJson,
};

interface Props {
  busy: boolean;
  submitError?: string | null;
  onClose: () => void;
  onSubmit: (rawBody: string) => Promise<void>;
}

function sanitizeUiError(msg: string): { summary: string; detail: string | null } {
  const lines = msg
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter(Boolean);
  const firstLine = (lines[0] ?? '').slice(0, 280);
  const extra = lines.slice(1).join(' ').trim().slice(0, 400);
  return {
    summary: firstLine || 'Unable to process CycloneDX SBOM payload. Verify the JSON format and try again.',
    detail: extra || (msg.length > 280 ? msg.slice(0, 600) : null),
  };
}

export const SbomImportModal: React.FC<Props> = ({ busy, submitError, onClose, onSubmit }) => {
  const [rawBody, setRawBody] = useState<string>('');
  const [fileName, setFileName] = useState<string | null>(null);
  const [localError, setLocalError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState<boolean>(false);
  const [isDragging, setIsDragging] = useState<boolean>(false);
  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const browseButtonRef = useRef<HTMLButtonElement | null>(null);
  const inFlightRef = useRef<boolean>(false);

  const isLocked = busy || submitting;

  useEffect(() => {
    browseButtonRef.current?.focus();
  }, []);

  useEffect(() => {
    const onKeyDown = (evt: KeyboardEvent) => {
      if (evt.key === 'Escape' && !isLocked) {
        onClose();
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [isLocked, onClose]);

  async function processSelectedFile(file: File | undefined) {
    if (!file) return;
    if (!file.name.toLowerCase().endsWith('.json')) {
      setLocalError('Unsupported file type. Select a CycloneDX .json or .cdx.json file.');
      setFileName(null);
      return;
    }
    if (file.size > MAX_SBOM_UPLOAD_BYTES) {
      setLocalError(
        `File "${file.name}" is ${file.size.toLocaleString()} bytes, exceeding the ${MAX_SBOM_UPLOAD_BYTES.toLocaleString()}-byte (64 KB) import limit. Trim non-essential metadata before importing.`,
      );
      setFileName(null);
      return;
    }
    try {
      const content = await file.text();
      setRawBody(content);
      setFileName(file.name);
      setLocalError(validateClientCycloneDxJson(content));
    } catch {
      setLocalError(`Unable to read "${file.name}". Check file permissions and try again.`);
      setFileName(null);
    }
  }

  async function handleFileChange(e: React.ChangeEvent<HTMLInputElement>) {
    const file = e.target.files?.[0];
    await processSelectedFile(file);
    e.target.value = '';
  }

  async function handleDrop(e: React.DragEvent<HTMLDivElement>) {
    e.preventDefault();
    e.stopPropagation();
    setIsDragging(false);
    if (isLocked) return;
    const file = e.dataTransfer?.files?.[0];
    await processSelectedFile(file);
  }

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    if (inFlightRef.current || isLocked) return;

    const validationErr = validateClientCycloneDxJson(rawBody);
    if (validationErr) {
      setLocalError(validationErr);
      return;
    }

    setLocalError(null);
    setSubmitting(true);
    inFlightRef.current = true;
    try {
      await onSubmit(rawBody);
    } finally {
      inFlightRef.current = false;
      setSubmitting(false);
    }
  }

  const parsedServerError = submitError ? sanitizeUiError(submitError) : null;
  const displayedError = localError ?? parsedServerError?.summary ?? null;
  const clientSummary = rawBody.trim() ? inspectClientCycloneDxSummary(rawBody) : null;
  const byteSize = clientSummary?.byteLength ?? 0;

  return (
    <div
      className="rt-modal-backdrop"
      role="dialog"
      aria-modal="true"
      aria-label="Import SBOM"
      onClick={(e) => {
        if (e.target === e.currentTarget && !isLocked) onClose();
      }}
    >
      <div className="rt-modal" aria-busy={isLocked}>
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 14 }}>
          <div>
            <h2 style={{ margin: 0, fontSize: 18, fontWeight: 500, color: 'var(--rt-ink)' }}>
              Import SBOM
            </h2>
            <p className="rt-subtitle" style={{ margin: '4px 0 0' }}>
              Upload a CycloneDX JSON file (versions 1.4, 1.5, or 1.6 up to 64 KB) or paste JSON below.
            </p>
          </div>
          <button className="rt-btn rt-btn-compact" type="button" disabled={isLocked} onClick={onClose}>
            Close
          </button>
        </div>

        {isLocked && (
          <div className="rt-banner" role="status" style={{ marginBottom: 12 }}>
            Validating CycloneDX SBOM and updating project releases...
          </div>
        )}

        {displayedError && (
          <div className="rt-banner rt-banner-error" role="alert" style={{ display: 'grid', gap: 6 }}>
            <div>{displayedError}</div>
            {!localError && parsedServerError?.detail && (
              <details style={{ fontSize: 12, color: 'var(--rt-ink-subtle)' }}>
                <summary style={{ cursor: 'pointer', fontWeight: 500 }}>Technical details</summary>
                <div style={{ marginTop: 4, fontFamily: "'JetBrains Mono', ui-monospace, monospace", wordBreak: 'break-word' }}>
                  {parsedServerError.detail}
                </div>
              </details>
            )}
          </div>
        )}

        {!displayedError && !isLocked && clientSummary?.valid && (
          <div className="rt-banner" role="status" style={{ marginBottom: 12 }}>
            Ready to import · CycloneDX {clientSummary.specVersion} · {clientSummary.componentCount}{' '}
            {clientSummary.componentCount === 1 ? 'package' : 'packages'}
            {clientSummary.dependencyCount > 0
              ? ` · ${clientSummary.dependencyCount} dependency ${clientSummary.dependencyCount === 1 ? 'group' : 'groups'}`
              : ''}{' '}
            ({byteSize.toLocaleString()} bytes)
          </div>
        )}

        <form onSubmit={(e) => void handleSubmit(e)} style={{ display: 'grid', gap: 12 }}>
          <div className="rt-field">
            <span>Upload CycloneDX JSON file</span>
            <div
              className={`rt-dropzone ${isDragging ? 'rt-dropzone-active' : ''} ${displayedError ? 'rt-dropzone-error' : ''}`}
              onDragEnter={(e) => {
                e.preventDefault();
                e.stopPropagation();
                if (!isLocked) setIsDragging(true);
              }}
              onDragOver={(e) => {
                e.preventDefault();
                e.stopPropagation();
                if (!isLocked) setIsDragging(true);
              }}
              onDragLeave={(e) => {
                e.preventDefault();
                e.stopPropagation();
                setIsDragging(false);
              }}
              onDrop={(e) => void handleDrop(e)}
            >
              <input
                ref={fileInputRef}
                type="file"
                accept=".json,.cdx.json,application/json"
                aria-label="CycloneDX JSON file"
                className="rt-sr-only"
                disabled={isLocked}
                onChange={(e) => void handleFileChange(e)}
              />
              <div style={{ display: 'grid', gap: 4 }}>
                <div style={{ fontSize: 13, fontWeight: 500, color: 'var(--rt-ink)' }}>
                  {fileName
                    ? `Selected file: ${fileName}`
                    : isDragging
                      ? 'Drop CycloneDX JSON file here'
                      : 'Drag and drop a CycloneDX JSON file here, or choose a file'}
                </div>
                <div style={{ fontSize: 12, color: 'var(--rt-ink-muted)' }}>
                  Accepts .json or .cdx.json (CycloneDX 1.4–1.6, max {MAX_SBOM_UPLOAD_BYTES.toLocaleString()} bytes). Duplicate imports are safely skipped.
                </div>
              </div>
              <div className="rt-actions" style={{ gap: 8 }}>
                <button
                  ref={browseButtonRef}
                  type="button"
                  className="rt-btn rt-btn-compact"
                  disabled={isLocked}
                  onClick={() => fileInputRef.current?.click()}
                >
                  {fileName ? 'Replace file' : 'Choose JSON file'}
                </button>
                {(fileName || rawBody.trim().length > 0) && (
                  <button
                    type="button"
                    className="rt-btn rt-btn-compact"
                    disabled={isLocked}
                    onClick={() => {
                      setRawBody('');
                      setFileName(null);
                      setLocalError(null);
                    }}
                  >
                    Clear
                  </button>
                )}
              </div>
            </div>
          </div>

          <div className="rt-sample-callout">
            <div style={{ fontSize: 12, color: 'var(--rt-ink-subtle)' }}>
              <strong style={{ color: 'var(--rt-ink)' }}>Need an example file?</strong>{' '}
              Download <span className="rt-mono-chip">sample-cyclonedx-1.5.json</span> (example CycloneDX 1.5 test data — not real customer inventory).
            </div>
            <button
              type="button"
              className="rt-link-btn"
              style={{ fontSize: 12.5, flexShrink: 0 }}
              disabled={isLocked}
              onClick={() => downloadSampleCycloneDxSbom()}
            >
              Download sample SBOM
            </button>
          </div>

          <label className="rt-field">
            <span>Or paste CycloneDX JSON ({byteSize.toLocaleString()} / {MAX_SBOM_UPLOAD_BYTES.toLocaleString()} bytes)</span>
            <textarea
              className="rt-input"
              style={{ minHeight: 160, fontFamily: "'JetBrains Mono', ui-monospace, monospace", fontSize: 12, padding: 10 }}
              placeholder='{"bomFormat":"CycloneDX","specVersion":"1.5","serialNumber":"urn:uuid:...","version":1,"components":[...]}'
              aria-label="CycloneDX JSON payload"
              disabled={isLocked}
              value={rawBody}
              onChange={(e) => {
                setRawBody(e.target.value);
                setFileName(null);
                if (localError) setLocalError(null);
              }}
            />
          </label>

          <div style={{ display: 'flex', justifyContent: 'flex-end', gap: 8, marginTop: 4 }}>
            <button className="rt-btn" type="button" disabled={isLocked} onClick={onClose}>
              Cancel
            </button>
            <button className="rt-btn rt-btn-primary" type="submit" disabled={isLocked || !rawBody.trim()}>
              {isLocked ? 'Importing SBOM...' : 'Import SBOM'}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
};
