import React, { useEffect, useRef, useState } from 'react';
import { Assembly, Supplier } from '../types';
import { formatStandard } from '../utils/editorialFormat';

export interface CreateLotFormPayload {
  lotCode: string;
  partNumber: string;
  partName: string;
  purl?: string;
  firmwareVersion?: string;
  status: 'AT_RISK' | 'QUARANTINED' | 'CLEARED';
  unitCount: number;
  unitCostUsd: number;
  supplierId?: string;
  newSupplierName?: string;
  newSupplierRegion?: string;
  assemblyId?: string;
  newAssemblyName?: string;
  newAssemblyStandard?: 'PCI_DSS_4_0' | 'SOC2_TYPE_II' | 'ISO_27001' | 'FDA_21_CFR_820' | 'ISO_26262' | 'AS9100';
  newAssemblySlaPerDay?: number;
  issueKey?: string;
  autoCreateCapa?: boolean;
  qaNote?: string;
}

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
  const [lotCode, setLotCode] = useState('');
  const [partNumber, setPartNumber] = useState('');
  const [partName, setPartName] = useState('');
  const [purl, setPurl] = useState('');
  const [firmwareVersion, setFirmwareVersion] = useState('');
  const [status, setStatus] = useState<'AT_RISK' | 'QUARANTINED' | 'CLEARED'>('AT_RISK');
  const [unitCount, setUnitCount] = useState('');
  const [unitCostUsd, setUnitCostUsd] = useState('');

  const [useNewSupplier, setUseNewSupplier] = useState(suppliers.length === 0);
  const [supplierId, setSupplierId] = useState(suppliers[0]?.id ?? '');
  const [newSupplierName, setNewSupplierName] = useState('');
  const [newSupplierRegion, setNewSupplierRegion] = useState('');

  const [useNewAssembly, setUseNewAssembly] = useState(assemblies.length === 0);
  const [assemblyId, setAssemblyId] = useState(assemblies[0]?.id ?? '');
  const [newAssemblyName, setNewAssemblyName] = useState('');
  const [newAssemblyStandard, setNewAssemblyStandard] = useState<'PCI_DSS_4_0' | 'SOC2_TYPE_II' | 'ISO_27001'>('PCI_DSS_4_0');
  const [newAssemblySlaPerDay, setNewAssemblySlaPerDay] = useState('');
  const [issueKey, setIssueKey] = useState('');
  const [autoCreateCapa, setAutoCreateCapa] = useState(true);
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
    const trimmedCode = lotCode.trim();
    const units = Number(unitCount);
    const cost = Number(unitCostUsd);
    const sla = Number(newAssemblySlaPerDay);

    if (!trimmedCode || !partNumber.trim() || !partName.trim()) {
      setLocalError('Release Code, Package Name / ID, and Package Display Name are required');
      return;
    }
    const trimmedPurl = purl.trim();
    if (trimmedPurl && !trimmedPurl.startsWith('pkg:')) {
      setLocalError('Package PURL must start with "pkg:" (e.g. pkg:npm/%40core/rate-limiter@2.1.0)');
      return;
    }
    if (!/^[A-Za-z0-9_.:-]{1,48}$/.test(trimmedCode)) {
      setLocalError('Release Code may only include letters, numbers, hyphens, underscores, dots, or colons');
      return;
    }
    if (!Number.isFinite(units) || units <= 0 || units > 1000000 || !Number.isFinite(cost) || cost <= 0 || cost > 1000000) {
      setLocalError('Active deployments and estimated per-node cost must be positive numbers up to 1,000,000');
      return;
    }
    if (useNewSupplier && !newSupplierName.trim()) {
      setLocalError('Upstream registry name is required');
      return;
    }
    if (useNewAssembly && newAssemblyName.trim() && (!Number.isFinite(sla) || sla <= 0 || sla > 500000)) {
      setLocalError('Daily SLA penalty must be between $1 and $500,000');
      return;
    }
    setLocalError(null);

    await onSubmit({
      lotCode: trimmedCode,
      partNumber: partNumber.trim(),
      partName: partName.trim(),
      purl: trimmedPurl || undefined,
      firmwareVersion: firmwareVersion.trim() || undefined,
      status,
      unitCount: Math.round(units),
      unitCostUsd: Math.round(cost * 100) / 100,
      supplierId: !useNewSupplier && supplierId ? supplierId : undefined,
      newSupplierName: useNewSupplier ? newSupplierName.trim() : undefined,
      newSupplierRegion: useNewSupplier ? newSupplierRegion.trim() : undefined,
      assemblyId: !useNewAssembly && assemblyId ? assemblyId : undefined,
      newAssemblyName: useNewAssembly && newAssemblyName.trim() ? newAssemblyName.trim() : undefined,
      newAssemblyStandard: useNewAssembly && newAssemblyName.trim() ? newAssemblyStandard : undefined,
      newAssemblySlaPerDay: useNewAssembly && newAssemblyName.trim() ? sla : undefined,
      issueKey: issueKey.trim() || undefined,
      autoCreateCapa: !issueKey.trim() && autoCreateCapa,
      qaNote: qaNote.trim() || undefined,
    });
  }

  const displayedError = localError ?? submitError ?? null;

  return (
    <div
      className="rt-modal-backdrop"
      role="dialog"
      aria-modal="true"
      aria-label="Register package release"
      onClick={(e) => {
        if (e.target === e.currentTarget && !busy) onClose();
      }}
    >
      <div className="rt-modal">
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 12 }}>
          <div>
            <h2 style={{ margin: 0, fontSize: 18, fontWeight: 500, color: 'var(--rt-ink)' }}>Add package release</h2>
            <p className="rt-subtitle" style={{ margin: '4px 0 0' }}>
              Manually track a package when a software bill of materials (SBOM) is unavailable. Deployment counts help estimate service impact.
            </p>
          </div>
          <button className="rt-btn rt-btn-compact" type="button" disabled={busy} onClick={onClose}>Close</button>
        </div>
        {displayedError && <div className="rt-banner rt-banner-error" role="alert">{displayedError}</div>}

        <form onSubmit={(e) => void handleFormSubmit(e)} className="rt-form-grid">
          <label className="rt-field">
            <span>Release Code *</span>
            <input ref={firstInputRef} className="rt-input" placeholder="e.g. REL-2611-118A" value={lotCode} onChange={(e) => setLotCode(e.target.value)} maxLength={48} />
          </label>
          <label className="rt-field">
            <span>Package Name / ID *</span>
            <input className="rt-input" placeholder="e.g. @core/rate-limiter" value={partNumber} onChange={(e) => setPartNumber(e.target.value)} maxLength={48} />
          </label>
          <label className="rt-field">
            <span>Package Display Name *</span>
            <input className="rt-input" placeholder="e.g. Redis Rate Limiter" value={partName} onChange={(e) => setPartName(e.target.value)} maxLength={120} />
          </label>
          <label className="rt-field">
            <span>Version</span>
            <input className="rt-input" placeholder="e.g. 2.1.0" value={firmwareVersion} onChange={(e) => setFirmwareVersion(e.target.value)} maxLength={48} />
          </label>
          <label className="rt-field" style={{ gridColumn: '1 / -1' }}>
            <span>Package URL / PURL (optional)</span>
            <input
              className="rt-input"
              placeholder="e.g. pkg:npm/%40core/rate-limiter@2.1.0 (optional)"
              aria-label="Package URL (PURL)"
              value={purl}
              onChange={(e) => setPurl(e.target.value)}
              maxLength={512}
            />
          </label>
          <label className="rt-field">
            <span>Initial release status</span>
            <select className="rt-select" value={status} onChange={(e) => setStatus(e.target.value as CreateLotFormPayload['status'])}>
              <option value="AT_RISK">At Risk</option>
              <option value="QUARANTINED">On Hold</option>
              <option value="CLEARED">Cleared</option>
            </select>
          </label>
          <div className="rt-field">
            <span>Deployments &amp; hourly/unit cost model (USD) *</span>
            <div style={{ display: 'flex', gap: 8 }}>
              <input
                className="rt-input"
                type="number"
                min={1}
                step={1}
                placeholder="Qty (e.g. 100)"
                aria-label="Estimated deployed instances"
                value={unitCount}
                onChange={(e) => setUnitCount(e.target.value)}
              />
              <input
                className="rt-input"
                type="number"
                min={0.01}
                step="any"
                placeholder="USD (e.g. 50)"
                aria-label="Estimated cost per node in USD"
                value={unitCostUsd}
                onChange={(e) => setUnitCostUsd(e.target.value)}
              />
            </div>
            <span style={{ fontSize: 11, color: 'var(--rt-ink-muted)', fontWeight: 400 }}>
              Required by the SLA exposure calculator; enter positive values (&gt; 0).
            </span>
          </div>

          <div className="rt-field" style={{ gridColumn: '1 / -1' }}>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
              <span>Upstream Registry / Source</span>
              {suppliers.length > 0 && (
                <button type="button" className="rt-link-btn" onClick={() => setUseNewSupplier(!useNewSupplier)}>
                  {useNewSupplier ? 'Choose Existing Registry' : '+ Add New Registry'}
                </button>
              )}
            </div>
            {useNewSupplier ? (
              <div style={{ display: 'flex', gap: 8 }}>
                <input className="rt-input" aria-label="New Registry Name" placeholder="Registry / Vendor Name" value={newSupplierName} onChange={(e) => setNewSupplierName(e.target.value)} />
                <input className="rt-input" aria-label="New Registry Region" placeholder="Region (e.g. us-east-1)" value={newSupplierRegion} onChange={(e) => setNewSupplierRegion(e.target.value)} />
              </div>
            ) : (
              <select className="rt-select" aria-label="Existing Upstream Registry" value={supplierId} onChange={(e) => setSupplierId(e.target.value)}>
                {suppliers.map((s) => (
                  <option key={s.id} value={s.id}>{s.name} ({s.region})</option>
                ))}
              </select>
            )}
          </div>

          <div className="rt-field" style={{ gridColumn: '1 / -1' }}>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
              <span>Downstream Production Service</span>
              {assemblies.length > 0 && (
                <button type="button" className="rt-link-btn" onClick={() => setUseNewAssembly(!useNewAssembly)}>
                  {useNewAssembly ? 'Choose Existing Service' : '+ Add New Service'}
                </button>
              )}
            </div>
            {useNewAssembly ? (
              <div style={{ display: 'grid', gridTemplateColumns: '2fr 1fr 1fr', gap: 8 }}>
                <input className="rt-input" aria-label="New Service Name" placeholder="Service Name" value={newAssemblyName} onChange={(e) => setNewAssemblyName(e.target.value)} />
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
                <input className="rt-input" type="number" min={1} max={500000} aria-label="Daily SLA Penalty USD" placeholder="Downtime SLA $/day (required for new service)" value={newAssemblySlaPerDay} onChange={(e) => setNewAssemblySlaPerDay(e.target.value)} />
              </div>
            ) : (
              <select className="rt-select" aria-label="Existing Downstream Service" value={assemblyId} onChange={(e) => setAssemblyId(e.target.value)}>
                {assemblies.map((a) => (
                  <option key={a.id} value={a.id}>{a.name} ({formatStandard(a.regulatedStandard)})</option>
                ))}
              </select>
            )}
          </div>

          <label className="rt-field" style={{ gridColumn: '1 / -1' }}>
            <span>Release / Triage Note (Optional)</span>
            <input className="rt-input" placeholder="e.g. Advisory review or release context" value={qaNote} onChange={(e) => setQaNote(e.target.value)} maxLength={200} />
          </label>

          <label className="rt-field" style={{ gridColumn: '1 / -1' }}>
            <span>Link Existing Jira Issue (Optional, e.g. PROJ-1)</span>
            <input className="rt-input" placeholder="Leave blank to create a Jira issue automatically" value={issueKey} onChange={(e) => setIssueKey(e.target.value)} maxLength={24} />
          </label>

          {!issueKey.trim() && (
            <label style={{ gridColumn: '1 / -1', display: 'flex', alignItems: 'center', gap: 8, fontSize: 12, color: 'var(--rt-ink-subtle)' }}>
              <input type="checkbox" checked={autoCreateCapa} onChange={(e) => setAutoCreateCapa(e.target.checked)} />
              <span>Automatically create and link a tracking Jira issue in this project</span>
            </label>
          )}

          <div style={{ gridColumn: '1 / -1', display: 'flex', justifyContent: 'flex-end', gap: 8, marginTop: 8 }}>
            <button className="rt-btn" type="button" disabled={busy} onClick={onClose}>Cancel</button>
            <button className="rt-btn rt-btn-primary" type="submit" disabled={busy}>
              Register release
            </button>
          </div>
        </form>
      </div>
    </div>
  );
};
