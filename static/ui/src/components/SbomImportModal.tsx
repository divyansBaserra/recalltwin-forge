import React, { useEffect, useRef, useState } from 'react';

export const MAX_SBOM_UPLOAD_BYTES = 65_536;
const SUPPORTED_CYCLONEDX_VERSIONS = new Set(['1.4', '1.5', '1.6']);

interface Props {
  busy: boolean;
  submitError?: string | null;
  onClose: () => void;
  onSubmit: (rawBody: string) => Promise<void>;
}

function sanitizeUiError(msg: string): string {
  const firstLine = msg.split(/\r?\n/)[0]?.trim() ?? '';
  return firstLine.slice(0, 280) || 'Unable to process CycloneDX SBOM payload.';
}

export function buildSampleCycloneDxSbomJson(): string {
  const randomPart =
    typeof crypto !== 'undefined' && typeof crypto.randomUUID === 'function'
      ? crypto.randomUUID()
      : `${Date.now().toString(16)}-4000-8000-000000000001`;
  return JSON.stringify(
    {
      bomFormat: 'CycloneDX',
      specVersion: '1.5',
      serialNumber: `urn:uuid:${randomPart}`,
      version: 1,
      metadata: {
        component: {
          type: 'application',
          name: 'sample-web-service',
          version: '1.0.0',
          'bom-ref': 'service-root',
        },
      },
      components: [
        {
          type: 'library',
          name: 'express',
          version: '4.19.2',
          purl: 'pkg:npm/express@4.19.2',
          'bom-ref': 'pkg-express-4.19.2',
        },
        {
          type: 'library',
          name: 'lodash',
          version: '4.17.21',
          purl: 'pkg:npm/lodash@4.17.21',
          'bom-ref': 'pkg-lodash-4.17.21',
        },
      ],
      dependencies: [
        {
          ref: 'service-root',
          dependsOn: ['pkg-express-4.19.2', 'pkg-lodash-4.17.21'],
        },
      ],
    },
    null,
    2,
  );
}

export function downloadSampleCycloneDxSbom(): void {
  const content = buildSampleCycloneDxSbomJson();
  const blob = new Blob([content], { type: 'application/json;charset=utf-8' });
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url;
  link.download = 'sample-cyclonedx-1.5.json';
  link.click();
  window.setTimeout(() => URL.revokeObjectURL(url), 1000);
}

export function validateClientCycloneDxJson(rawText: string): string | null {
  const trimmed = rawText.trim();
  if (!trimmed) {
    return 'Select a CycloneDX JSON file or paste a valid CycloneDX 1.4–1.6 JSON payload.';
  }
  const byteLen = new TextEncoder().encode(rawText).length;
  if (byteLen > MAX_SBOM_UPLOAD_BYTES) {
    return `SBOM payload is ${byteLen.toLocaleString()} bytes, exceeding the ${MAX_SBOM_UPLOAD_BYTES.toLocaleString()}-byte limit.`;
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(rawText);
  } catch {
    return 'Invalid file: expected valid JSON.';
  }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    return 'Unsupported format: expected CycloneDX 1.4–1.6 JSON.';
  }
  const doc = parsed as Record<string, unknown>;
  if (
    doc.spdxVersion !== undefined ||
    doc.SPDXID !== undefined ||
    doc.bomFormat !== 'CycloneDX' ||
    typeof doc.specVersion !== 'string' ||
    !SUPPORTED_CYCLONEDX_VERSIONS.has(doc.specVersion)
  ) {
    return 'Unsupported format: expected CycloneDX 1.4–1.6 JSON.';
  }
  if (!Array.isArray(doc.components) || doc.components.length === 0) {
    return 'No packages found in this SBOM file.';
  }
  return null;
}

export const SbomImportModal: React.FC<Props> = ({ busy, submitError, onClose, onSubmit }) => {
  const [rawBody, setRawBody] = useState<string>('');
  const [fileName, setFileName] = useState<string | null>(null);
  const [localError, setLocalError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState<boolean>(false);
  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const inFlightRef = useRef<boolean>(false);

  const isLocked = busy || submitting;

  useEffect(() => {
    const onKeyDown = (evt: KeyboardEvent) => {
      if (evt.key === 'Escape' && !isLocked) {
        onClose();
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [isLocked, onClose]);

  async function handleFileChange(e: React.ChangeEvent<HTMLInputElement>) {
    const file = e.target.files?.[0];
    if (!file) return;
    if (!file.name.toLowerCase().endsWith('.json')) {
      setLocalError('Unsupported file type. Select a CycloneDX .json or .cdx.json file.');
      setFileName(null);
      return;
    }
    if (file.size > MAX_SBOM_UPLOAD_BYTES) {
      setLocalError(
        `File "${file.name}" is ${file.size.toLocaleString()} bytes, exceeding the ${MAX_SBOM_UPLOAD_BYTES.toLocaleString()}-byte limit.`,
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
      setLocalError(`Unable to read "${file.name}".`);
      setFileName(null);
    }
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

  const displayedError = localError ?? (submitError ? sanitizeUiError(submitError) : null);
  const byteSize = rawBody ? new TextEncoder().encode(rawBody).length : 0;

  return (
    <div
      className="rt-modal-backdrop"
      role="dialog"
      aria-modal="true"
      aria-label="Import CycloneDX SBOM"
      onClick={(e) => {
        if (e.target === e.currentTarget && !isLocked) onClose();
      }}
    >
      <div className="rt-modal">
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 16 }}>
          <div>
            <h2 style={{ margin: 0, fontSize: 18, fontWeight: 500, color: 'var(--rt-ink)' }}>
              Import package list (CycloneDX SBOM)
            </h2>
            <p className="rt-subtitle" style={{ margin: '4px 0 0' }}>
              Supports CycloneDX 1.4, 1.5, and 1.6 JSON files up to {MAX_SBOM_UPLOAD_BYTES.toLocaleString()} bytes
            </p>
          </div>
          <button className="rt-btn rt-btn-compact" type="button" disabled={isLocked} onClick={onClose}>
            Close
          </button>
        </div>

        {displayedError && (
          <div className="rt-banner rt-banner-error" role="alert">
            {displayedError}
          </div>
        )}

        <form onSubmit={(e) => void handleSubmit(e)} style={{ display: 'grid', gap: 12 }}>
          <div className="rt-field">
            <span>Upload CycloneDX JSON File</span>
            <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
              <input
                ref={fileInputRef}
                type="file"
                accept=".json,application/json"
                aria-label="CycloneDX JSON file"
                disabled={isLocked}
                onChange={(e) => void handleFileChange(e)}
              />
              {fileName && (
                <span className="rt-mono-chip">
                  {fileName} ({byteSize.toLocaleString()} B)
                </span>
              )}
            </div>
          </div>

          <label className="rt-field">
            <span>Or Paste CycloneDX JSON ({byteSize.toLocaleString()} / {MAX_SBOM_UPLOAD_BYTES.toLocaleString()} bytes)</span>
            <textarea
              className="rt-input"
              style={{ minHeight: 180, fontFamily: "'JetBrains Mono', ui-monospace, monospace", fontSize: 12, padding: 10 }}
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
              {isLocked ? 'Importing package list...' : 'Import package list'}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
};
