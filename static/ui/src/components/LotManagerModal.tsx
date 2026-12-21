import React, { useEffect, useRef, useState } from 'react';
import { Assembly, Supplier } from '../types';
import { formatStandard } from '../utils/editorialFormat';
import {
  buildCreateReleaseSubmission,
  CreateReleaseSubmissionPayload,
} from '../utils/navigationModel';

export type CreateLotFormPayload = CreateReleaseSubmissionPayload;

interface Props {
  suppliers: Supplier[];
  assemblies: Assembly[];
  busy: boolean;
  submitError?: string | null;
  onClose: () => void;
  onSubmit: (payload: CreateLotFormPayload) => Promise<void>;
}

export const LotManagerModal: React.FC<Props> = ({
  suppliers,
  assemblies,
  busy,
  submitError,
  onClose,
  onSubmit,
}) => {
  const [packageName, setPackageName] = useState('');
  const [version, setVersion] = useState('');
  const [status, setStatus] = useState<'AT_RISK' | 'QUARANTINED' | 'CLEARED'>('AT_RISK');
  const [issueKey, setIssueKey] = useState('');
  const [autoCreateIssue, setAutoCreateIssue] = useState(false);

  const [showAdvanced, setShowAdvanced] = useState(false);
  const [releaseCode, setReleaseCode] = useState('');
  const [displayName, setDisplayName] = useState('');
  const [purl, setPurl] = useState('');
  const [unitCount, setUnitCount] = useState('');
  const [unitCostUsd, setUnitCostUsd] = useState('');

  const [useNewSupplier, setUseNewSupplier] = useState(false);
  const [supplierId, setSupplierId] = useState(suppliers[0]?.id ?? '');
  const [newSupplierName, setNewSupplierName] = useState('');
  const [newSupplierRegion, setNewSupplierRegion] = useState('');

  const [useNewAssembly, setUseNewAssembly] = useState(false);
  const [assemblyId, setAssemblyId] = useState('');
  const [newAssemblyName, setNewAssemblyName] = useState('');
  const [newAssemblyStandard, setNewAssemblyStandard] = useState<'PCI_DSS_4_0' | 'SOC2_TYPE_II' | 'ISO_27001'>('PCI_DSS_4_0');
  const [newAssemblySlaPerDay, setNewAssemblySlaPerDay] = useState('');
  const [qaNote, setQaNote] = useState('');

  const [localError, setLocalError] = useState<string | null>(null);
  const firstInputRef = useRef<HTMLInputElement | null>(null);

  useEffect(() => {
    firstInputRef.current?.focus();
    const onKeyDown = (evt: KeyboardEvent) => {
      if (evt.key === 'Escape' && !busy) {
        onClose();
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [busy, onClose]);

  async function handleFormSubmit(e: React.FormEvent) {
    e.preventDefault();
    const result = buildCreateReleaseSubmission(
      {
        packageName,
        version,
        status,
        issueKey,
        autoCreateIssue,
        releaseCode,
        displayName,
        purl,
        unitCount,
        unitCostUsd,
        useNewSupplier,
        supplierId,
        newSupplierName,
        newSupplierRegion,
        useNewAssembly,
        assemblyId,
        newAssemblyName,
        newAssemblyStandard,
        newAssemblySlaPerDay,
        qaNote,
      },
      { hasExistingSuppliers: suppliers.length > 0 },
    );

    if (!result.ok) {
      setLocalError(result.error);
      if (result.revealAdvanced) {
        setShowAdvanced(true);
      }
      return;
    }

    setLocalError(null);
    await onSubmit(result.payload);
  }

  const displayedError = localError ?? submitError ?? null;

  return (
    <div
      className="rt-modal-backdrop"
      role="dialog"
      aria-modal="true"
      aria-label="Add package release"
      onClick={(e) => {
        if (e.target === e.currentTarget && !busy) onClose();
      }}
    >
      <div className="rt-modal">
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 14 }}>
          <div>
            <h2 style={{ margin: 0, fontSize: 18, fontWeight: 500, color: 'var(--rt-ink)' }}>Add package release</h2>
            <p className="rt-subtitle" style={{ margin: '3px 0 0' }}>
              Track a package version and optionally connect it to a Jira issue.
            </p>
          </div>
          <button className="rt-btn rt-btn-compact" type="button" disabled={busy} onClick={onClose}>
            Close
          </button>
        </div>

        {displayedError && (
          <div className="rt-banner rt-banner-error" role="alert">
            {displayedError}
          </div>
        )}

        <form noValidate onSubmit={(e) => void handleFormSubmit(e)} className="rt-form-grid">
          <label className="rt-field">
            <span>Package name *</span>
            <input
              ref={firstInputRef}
              className="rt-input"
              placeholder="e.g. express or @acme/auth-jwt"
              value={packageName}
              onChange={(e) => setPackageName(e.target.value)}
              maxLength={48}
            />
          </label>

          <label className="rt-field">
            <span>Version</span>
            <input
              className="rt-input"
              placeholder="e.g. 4.18.2"
              value={version}
              onChange={(e) => setVersion(e.target.value)}
              maxLength={48}
            />
          </label>

          <label className="rt-field">
            <span>Initial status</span>
            <select
              className="rt-select"
              aria-label="Initial status"
              value={status}
              onChange={(e) => setStatus(e.target.value as CreateLotFormPayload['status'])}
            >
              <option value="AT_RISK">Needs review</option>
              <option value="QUARANTINED">On hold</option>
              <option value="CLEARED">Ready</option>
            </select>
          </label>

          <label className="rt-field">
            <span>Linked Jira issue (optional)</span>
            <input
              className="rt-input"
              placeholder="e.g. KAN-9"
              value={issueKey}
              onChange={(e) => setIssueKey(e.target.value)}
              maxLength={24}
            />
          </label>

          {!issueKey.trim() && (
            <label
              style={{
                gridColumn: '1 / -1',
                display: 'flex',
                alignItems: 'center',
                gap: 8,
                fontSize: 12.5,
                color: 'var(--rt-ink-subtle)',
                cursor: 'pointer',
              }}
            >
              <input
                type="checkbox"
                checked={autoCreateIssue}
                onChange={(e) => setAutoCreateIssue(e.target.checked)}
              />
              <span>Create and link a tracking Jira issue in this project automatically</span>
            </label>
          )}

          <div className="rt-disclosure-card" style={{ gridColumn: '1 / -1' }}>
            <button
              type="button"
              className="rt-disclosure-trigger"
              aria-expanded={showAdvanced}
              onClick={() => setShowAdvanced((prev) => !prev)}
            >
              <span>
                <strong>Advanced impact &amp; compliance fields</strong>
                <span className="rt-disclosure-hint">
                  Release ID, PURL, deployments, cost model, source, service, compliance
                </span>
              </span>
              <span aria-hidden="true" style={{ fontSize: 12, color: 'var(--rt-ink-muted)' }}>
                {showAdvanced ? 'Hide' : 'Show'}
              </span>
            </button>

            {showAdvanced && (
              <div className="rt-form-grid" style={{ marginTop: 12 }}>
                <label className="rt-field">
                  <span>Release ID (optional)</span>
                  <input
                    className="rt-input"
                    placeholder="Auto-generated if left blank"
                    value={releaseCode}
                    onChange={(e) => setReleaseCode(e.target.value)}
                    maxLength={48}
                  />
                </label>

                <label className="rt-field">
                  <span>Display name (optional)</span>
                  <input
                    className="rt-input"
                    placeholder="Defaults to package name"
                    value={displayName}
                    onChange={(e) => setDisplayName(e.target.value)}
                    maxLength={120}
                  />
                </label>

                <label className="rt-field" style={{ gridColumn: '1 / -1' }}>
                  <span>Package URL / PURL (optional)</span>
                  <input
                    className="rt-input"
                    placeholder="e.g. pkg:npm/%40core/rate-limiter@2.1.0"
                    aria-label="Package URL (PURL)"
                    value={purl}
                    onChange={(e) => setPurl(e.target.value)}
                    maxLength={512}
                  />
                </label>

                <div className="rt-field" style={{ gridColumn: '1 / -1' }}>
                  <span>Tracked deployments &amp; per-unit cost model (USD)</span>
                  <div className="rt-form-grid">
                    <input
                      className="rt-input"
                      type="number"
                      min={1}
                      step={1}
                      placeholder="Deployments (e.g. 100)"
                      aria-label="Tracked deployments count"
                      value={unitCount}
                      onChange={(e) => setUnitCount(e.target.value)}
                    />
                    <input
                      className="rt-input"
                      type="number"
                      min={0.01}
                      step="any"
                      placeholder="Per-unit USD (e.g. 50)"
                      aria-label="Estimated cost per unit in USD"
                      value={unitCostUsd}
                      onChange={(e) => setUnitCostUsd(e.target.value)}
                    />
                  </div>
                  <span style={{ fontSize: 11.5, color: 'var(--rt-ink-muted)', fontWeight: 400 }}>
                    Leave both blank to use the 1 deployment / $1 default placeholder, or enter positive numbers for cost modeling.
                  </span>
                </div>

                <div className="rt-field" style={{ gridColumn: '1 / -1' }}>
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 8 }}>
                    <span>Package source / registry</span>
                    <button
                      type="button"
                      className="rt-link-btn"
                      onClick={() => setUseNewSupplier((prev) => !prev)}
                    >
                      {useNewSupplier
                        ? (suppliers.length > 0 ? 'Choose existing source' : 'Use default manual source')
                        : '+ Add new registry'}
                    </button>
                  </div>
                  {useNewSupplier ? (
                    <div className="rt-form-grid">
                      <input
                        className="rt-input"
                        aria-label="New Registry Name"
                        placeholder="Registry / Source name"
                        value={newSupplierName}
                        onChange={(e) => setNewSupplierName(e.target.value)}
                      />
                      <input
                        className="rt-input"
                        aria-label="New Registry Region"
                        placeholder="Region (optional, e.g. us-east-1)"
                        value={newSupplierRegion}
                        onChange={(e) => setNewSupplierRegion(e.target.value)}
                      />
                    </div>
                  ) : suppliers.length > 0 ? (
                    <select
                      className="rt-select"
                      aria-label="Existing package source"
                      value={supplierId}
                      onChange={(e) => setSupplierId(e.target.value)}
                    >
                      {suppliers.map((s) => (
                        <option key={s.id} value={s.id}>
                          {s.name} ({s.region})
                        </option>
                      ))}
                    </select>
                  ) : (
                    <span style={{ fontSize: 12, color: 'var(--rt-ink-muted)', fontWeight: 400 }}>
                      Uses default label “Manual package entry” unless you add a custom registry.
                    </span>
                  )}
                </div>

                <div className="rt-field" style={{ gridColumn: '1 / -1' }}>
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 8 }}>
                    <span>Affected service &amp; compliance (optional)</span>
                    <button
                      type="button"
                      className="rt-link-btn"
                      onClick={() => setUseNewAssembly((prev) => !prev)}
                    >
                      {useNewAssembly
                        ? (assemblies.length > 0 ? 'Choose existing service' : 'Skip service link')
                        : '+ Add new service'}
                    </button>
                  </div>
                  {useNewAssembly ? (
                    <div className="rt-form-grid">
                      <input
                        className="rt-input"
                        aria-label="New Service Name"
                        placeholder="Service name"
                        value={newAssemblyName}
                        onChange={(e) => setNewAssemblyName(e.target.value)}
                      />
                      <select
                        className="rt-select"
                        aria-label="Compliance Framework"
                        value={newAssemblyStandard}
                        onChange={(e) =>
                          setNewAssemblyStandard(e.target.value as 'PCI_DSS_4_0' | 'SOC2_TYPE_II' | 'ISO_27001')
                        }
                      >
                        <option value="PCI_DSS_4_0">PCI-DSS 4.0</option>
                        <option value="SOC2_TYPE_II">SOC 2 Type II</option>
                        <option value="ISO_27001">ISO 27001</option>
                      </select>
                      <input
                        className="rt-input"
                        type="number"
                        min={1}
                        max={500000}
                        aria-label="Daily SLA Penalty USD"
                        placeholder="Daily SLA penalty USD (required for new service)"
                        style={{ gridColumn: '1 / -1' }}
                        value={newAssemblySlaPerDay}
                        onChange={(e) => setNewAssemblySlaPerDay(e.target.value)}
                      />
                    </div>
                  ) : assemblies.length > 0 ? (
                    <select
                      className="rt-select"
                      aria-label="Existing affected service"
                      value={assemblyId}
                      onChange={(e) => setAssemblyId(e.target.value)}
                    >
                      <option value="">None (optional)</option>
                      {assemblies.map((a) => (
                        <option key={a.id} value={a.id}>
                          {a.name} ({formatStandard(a.regulatedStandard)})
                        </option>
                      ))}
                    </select>
                  ) : (
                    <span style={{ fontSize: 12, color: 'var(--rt-ink-muted)', fontWeight: 400 }}>
                      No services recorded yet (optional).
                    </span>
                  )}
                </div>

                <label className="rt-field" style={{ gridColumn: '1 / -1' }}>
                  <span>Release note (optional)</span>
                  <input
                    className="rt-input"
                    placeholder="e.g. Advisory review or rollout note"
                    value={qaNote}
                    onChange={(e) => setQaNote(e.target.value)}
                    maxLength={200}
                  />
                </label>
              </div>
            )}
          </div>

          <div style={{ gridColumn: '1 / -1', display: 'flex', justifyContent: 'flex-end', gap: 8, marginTop: 4 }}>
            <button className="rt-btn" type="button" disabled={busy} onClick={onClose}>
              Cancel
            </button>
            <button className="rt-btn rt-btn-primary" type="submit" disabled={busy}>
              {busy ? 'Adding release...' : 'Add release'}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
};
