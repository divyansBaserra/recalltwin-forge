import React, { useState } from 'react';
import { PackageIdentityRecord, SbomDocumentRecord } from '../types';
import { formatRegistryTrust } from '../utils/editorialFormat';
import { formatIdentityKindLabel } from '../utils/navigationModel';

interface SbomRefSummary {
  sbomId: string;
  componentRole: string;
  componentType?: string;
}

interface Props {
  lotCode: string;
  identity?: PackageIdentityRecord | null;
  sbomRefs?: ReadonlyArray<SbomRefSummary>;
  sbomsById?: ReadonlyMap<string, SbomDocumentRecord>;
  observedLinkCount?: number;
}

export const TechnicalDetailsDisclosure: React.FC<Props> = ({
  lotCode,
  identity,
  sbomRefs = [],
  sbomsById,
  observedLinkCount = 0,
}) => {
  const [open, setOpen] = useState(false);
  const [copiedKey, setCopiedKey] = useState<string | null>(null);

  function copyValue(key: string, value: string) {
    if (typeof navigator !== 'undefined' && navigator.clipboard?.writeText) {
      void navigator.clipboard.writeText(value).catch(() => {});
    }
    setCopiedKey(key);
    window.setTimeout(() => {
      setCopiedKey((cur) => (cur === key ? null : cur));
    }, 1400);
  }

  return (
    <div style={{ marginTop: 6 }}>
      <button
        type="button"
        className="rt-link-btn"
        aria-expanded={open}
        onClick={() => setOpen((prev) => !prev)}
        style={{ fontSize: 12 }}
      >
        {open ? 'Hide technical details' : 'Technical details'}
      </button>

      {open && (
        <div
          style={{
            marginTop: 8,
            padding: '10px 12px',
            borderRadius: 6,
            border: '1px solid var(--rt-border)',
            background: 'var(--rt-surface-raised)',
            display: 'grid',
            gap: 6,
            fontSize: 12,
          }}
        >
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
            <div style={{ minWidth: 0 }}>
              <span style={{ color: 'var(--rt-ink-subtle)' }}>Release ID:</span>{' '}
              <span className="rt-mono-chip" style={{ fontSize: 11 }}>{lotCode}</span>
            </div>
            <button
              type="button"
              className="rt-chip-btn"
              style={{ minHeight: 24 }}
              aria-label={`Copy release ID ${lotCode}`}
              onClick={() => copyValue('lot', lotCode)}
            >
              {copiedKey === 'lot' ? 'Copied' : 'Copy'}
            </button>
          </div>

          {identity?.canonicalPurl && (
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
              <div style={{ minWidth: 0, flex: '1 1 auto' }}>
                <span style={{ color: 'var(--rt-ink-subtle)' }}>PURL:</span>{' '}
                <span className="rt-mono-chip" style={{ fontSize: 11, wordBreak: 'break-all', whiteSpace: 'normal' }}>
                  {identity.canonicalPurl}
                </span>
              </div>
              <button
                type="button"
                className="rt-chip-btn"
                style={{ minHeight: 24 }}
                aria-label={`Copy PURL ${identity.canonicalPurl}`}
                onClick={() => copyValue('purl', identity.canonicalPurl!)}
              >
                {copiedKey === 'purl' ? 'Copied' : 'Copy'}
              </button>
            </div>
          )}

          {identity && (
            <>
              <div>
                <span style={{ color: 'var(--rt-ink-subtle)' }}>Identity type:</span>{' '}
                {formatIdentityKindLabel(identity.identityKind)} · {identity.ecosystem}
                {identity.namespace ? ` / ${identity.namespace}` : ''} / {identity.packageName}
              </div>
              <div>
                <span style={{ color: 'var(--rt-ink-subtle)' }}>Source trust:</span>{' '}
                {formatRegistryTrust(identity.registryTrust)} ({identity.registryTrust})
                {identity.registryOrigin && identity.registryOrigin !== 'UNSPECIFIED'
                  ? ` · ${identity.registryOrigin}`
                  : ''}
              </div>
              {identity.digestHex && (
                <div>
                  <span style={{ color: 'var(--rt-ink-subtle)' }}>Checksum:</span>{' '}
                  <span className="rt-mono-chip" style={{ fontSize: 11 }} title={`${identity.digestAlg ?? 'sha'}:${identity.digestHex}`}>
                    {identity.digestAlg ?? 'sha'}:{identity.digestHex.slice(0, 20)}...
                  </span>
                </div>
              )}
            </>
          )}

          {sbomRefs.length > 0 && (
            <div>
              <span style={{ color: 'var(--rt-ink-subtle)' }}>SBOM record:</span>{' '}
              {sbomRefs
                .slice(0, 2)
                .map((ref) => {
                  const doc = sbomsById?.get(ref.sbomId);
                  return doc ? `${ref.sbomId} (CDX ${doc.specVersion}, ${ref.componentRole})` : `${ref.sbomId} (${ref.componentRole})`;
                })
                .join(', ')}
              {observedLinkCount > 0 ? ` · ${observedLinkCount} graph edge(s)` : ''}
            </div>
          )}
        </div>
      )}
    </div>
  );
};
