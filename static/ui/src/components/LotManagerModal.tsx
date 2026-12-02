import React, { useEffect, useRef, useState } from 'react';
import { Assembly, Supplier } from '../types';
import { formatStandard } from '../utils/editorialFormat';

export interface CreateLotFormPayload {
  lotCode: string;
  partNumber: string;
  partName: string;
  firmwareVersion?: string;
  status: 'AT_RISK' | 'QUARANTINED' | 'CLEARED';
  unitCount: number;
  unitCostUsd: number;
  supplierId?: string;
  newSupplierName?: string;
  newSupplierRegion?: string;
  assemblyId?: string;
  newAssemblyName?: string;
  newAssemblyStandard?: 'FDA_21_CFR_820' | 'ISO_26262' | 'AS9100';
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
  const [lotCode, setLotCode] = useState('LOT-2026-W44-B');
  const [partNumber, setPartNumber] = useState('OFM-3120-C');
  const [partName, setPartName] = useState('Piezo Differential Flow Manifold');
  const [firmwareVersion, setFirmwareVersion] = useState('');
  const [status, setStatus] = useState<'AT_RISK' | 'QUARANTINED' | 'CLEARED'>('AT_RISK');
  const [unitCount, setUnitCount] = useState('350');
  const [unitCostUsd, setUnitCostUsd] = useState('160');

  const [useNewSupplier, setUseNewSupplier] = useState(suppliers.length === 0);
  const [supplierId, setSupplierId] = useState(suppliers[0]?.id ?? '');
  const [newSupplierName, setNewSupplierName] = useState('Helvetia MedComponents AG');
  const [newSupplierRegion, setNewSupplierRegion] = useState('Zurich, CH');

  const [useNewAssembly, setUseNewAssembly] = useState(assemblies.length === 0);
  const [assemblyId, setAssemblyId] = useState(assemblies[0]?.id ?? '');
  const [newAssemblyName, setNewAssemblyName] = useState('AeroVent ICU Ventilator X2');
  const [newAssemblyStandard, setNewAssemblyStandard] = useState<'FDA_21_CFR_820' | 'ISO_26262' | 'AS9100'>('FDA_21_CFR_820');
  const [newAssemblySlaPerDay, setNewAssemblySlaPerDay] = useState('14500');
  const [issueKey, setIssueKey] = useState('');
  const [autoCreateCapa, setAutoCreateCapa] = useState(true);
  const [qaNote, setQaNote] = useState('IQC lot inspection flagged for thermal offset check @ 37C');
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
      setLocalError('Lot Code, Part Number, and Part Name are required.');
      return;
    }
    if (!/^[A-Za-z0-9_.:-]{1,48}$/.test(trimmedCode)) {
      setLocalError('Lot Code may only include letters, numbers, hyphens, underscores, dots, or colons.');
      return;
    }
    if (!Number.isFinite(units) || units <= 0 || units > 1000000 || !Number.isFinite(cost) || cost <= 0 || cost > 1000000) {
      setLocalError('Unit Count and Unit Cost must be positive numbers up to 1,000,000.');
      return;
    }
    if (useNewSupplier && !newSupplierName.trim()) {
      setLocalError('New Supplier Name is required.');
      return;
    }
    if (useNewAssembly && newAssemblyName.trim() && (!Number.isFinite(sla) || sla <= 0 || sla > 500000)) {
      setLocalError('Daily SLA penalty must be between $1 and $500,000.');
      return;
    }
    setLocalError(null);

    await onSubmit({
      lotCode: trimmedCode,
      partNumber: partNumber.trim(),
      partName: partName.trim(),
      firmwareVersion: firmwareVersion.trim() || undefined,
      status,
      unitCount: Math.round(units),
      unitCostUsd: Math.round(cost * 100) / 100,
      supplierId: !useNewSupplier && supplierId ? supplierId : undefined,
      newSupplierName: useNewSupplier ? newSupplierName.trim() : undefined,
      newSupplierRegion: useNewSupplier ? newSupplierRegion.trim() : undefined,
      assemblyId: !useNewAssembly && assemblyId ? assemblyId : undefined,
      newAssemblyName: useNewAssembly ? newAssemblyName.trim() : undefined,
      newAssemblyStandard: useNewAssembly ? newAssemblyStandard : undefined,
      newAssemblySlaPerDay: useNewAssembly ? sla : undefined,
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
      aria-label="Register Component Lot"
      onClick={(e) => {
        if (e.target === e.currentTarget && !busy) onClose();
      }}
    >
      <div className="rt-modal">
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 12 }}>
          <h2 style={{ margin: 0, fontSize: 17 }}>Register Component Lot &amp; Lineage</h2>
          <button className="rt-btn" type="button" disabled={busy} onClick={onClose}>Close</button>
        </div>
        {displayedError && <div className="rt-banner rt-banner-error" role="alert">{displayedError}</div>}

        <form onSubmit={(e) => void handleFormSubmit(e)} className="rt-form-grid">
          <label className="rt-field">
            <span>Lot Code *</span>
            <input ref={firstInputRef} className="rt-input" value={lotCode} onChange={(e) => setLotCode(e.target.value)} maxLength={48} />
          </label>
          <label className="rt-field">
            <span>Part Number *</span>
            <input className="rt-input" value={partNumber} onChange={(e) => setPartNumber(e.target.value)} maxLength={48} />
          </label>
          <label className="rt-field">
            <span>Component Name *</span>
            <input className="rt-input" value={partName} onChange={(e) => setPartName(e.target.value)} maxLength={120} />
          </label>
          <label className="rt-field">
            <span>Firmware / Batch Rev</span>
            <input className="rt-input" placeholder="e.g. fw-4.2.1" value={firmwareVersion} onChange={(e) => setFirmwareVersion(e.target.value)} maxLength={48} />
          </label>
          <label className="rt-field">
            <span>Initial Disposition</span>
            <select className="rt-select" value={status} onChange={(e) => setStatus(e.target.value as CreateLotFormPayload['status'])}>
              <option value="AT_RISK">At Risk</option>
              <option value="QUARANTINED">Quarantined</option>
              <option value="CLEARED">Cleared</option>
            </select>
          </label>
          <div className="rt-field">
            <span>Unit Count / Cost (USD)</span>
            <div style={{ display: 'flex', gap: 8 }}>
              <input
                className="rt-input"
                type="number"
                min={1}
                step={1}
                aria-label="Unit Count"
                value={unitCount}
                onChange={(e) => setUnitCount(e.target.value)}
              />
              <input
                className="rt-input"
                type="number"
                min={0.01}
                step="any"
                aria-label="Unit Cost USD"
                value={unitCostUsd}
                onChange={(e) => setUnitCostUsd(e.target.value)}
              />
            </div>
          </div>

          <div className="rt-field" style={{ gridColumn: '1 / -1' }}>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
              <span>Upstream Supplier</span>
              {suppliers.length > 0 && (
                <button type="button" className="rt-link-btn" onClick={() => setUseNewSupplier(!useNewSupplier)}>
                  {useNewSupplier ? 'Choose Existing Supplier' : '+ Create New Supplier'}
                </button>
              )}
            </div>
            {useNewSupplier ? (
              <div style={{ display: 'flex', gap: 8 }}>
                <input className="rt-input" aria-label="New Supplier Name" placeholder="Supplier Name" value={newSupplierName} onChange={(e) => setNewSupplierName(e.target.value)} />
                <input className="rt-input" aria-label="New Supplier Region" placeholder="Region (e.g. Munich, DE)" value={newSupplierRegion} onChange={(e) => setNewSupplierRegion(e.target.value)} />
              </div>
            ) : (
              <select className="rt-select" aria-label="Existing Upstream Supplier" value={supplierId} onChange={(e) => setSupplierId(e.target.value)}>
                {suppliers.map((s) => (
                  <option key={s.id} value={s.id}>{s.name} ({s.region})</option>
                ))}
              </select>
            )}
          </div>

          <div className="rt-field" style={{ gridColumn: '1 / -1' }}>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
              <span>Downstream Regulated Assembly</span>
              {assemblies.length > 0 && (
                <button type="button" className="rt-link-btn" onClick={() => setUseNewAssembly(!useNewAssembly)}>
                  {useNewAssembly ? 'Choose Existing Assembly' : '+ Create New Assembly'}
                </button>
              )}
            </div>
            {useNewAssembly ? (
              <div style={{ display: 'grid', gridTemplateColumns: '2fr 1fr 1fr', gap: 8 }}>
                <input className="rt-input" aria-label="New Assembly Name" placeholder="Assembly Name" value={newAssemblyName} onChange={(e) => setNewAssemblyName(e.target.value)} />
                <select
                  className="rt-select"
                  aria-label="Regulatory Standard"
                  value={newAssemblyStandard}
                  onChange={(e) =>
                    setNewAssemblyStandard(e.target.value as 'FDA_21_CFR_820' | 'ISO_26262' | 'AS9100')
                  }
                >
                  <option value="FDA_21_CFR_820">FDA 21 CFR 820</option>
                  <option value="ISO_26262">ISO 26262</option>
                  <option value="AS9100">AS9100</option>
                </select>
                <input className="rt-input" type="number" min={1} max={500000} aria-label="Daily SLA Penalty USD" placeholder="SLA $/day" value={newAssemblySlaPerDay} onChange={(e) => setNewAssemblySlaPerDay(e.target.value)} />
              </div>
            ) : (
              <select className="rt-select" aria-label="Existing Downstream Assembly" value={assemblyId} onChange={(e) => setAssemblyId(e.target.value)}>
                {assemblies.map((a) => (
                  <option key={a.id} value={a.id}>{a.name} ({formatStandard(a.regulatedStandard)})</option>
                ))}
              </select>
            )}
          </div>

          <label className="rt-field" style={{ gridColumn: '1 / -1' }}>
            <span>IQC / QA Lab Observation Note (Optional)</span>
            <input className="rt-input" placeholder="e.g. 9/100 samples drifted >2.5% after burn-in" value={qaNote} onChange={(e) => setQaNote(e.target.value)} maxLength={200} />
          </label>

          <label className="rt-field" style={{ gridColumn: '1 / -1' }}>
            <span>Link Existing Jira CAPA Issue (Optional, e.g. KAN-1)</span>
            <input className="rt-input" placeholder="Leave blank to auto-create CAPA issue below" value={issueKey} onChange={(e) => setIssueKey(e.target.value)} maxLength={24} />
          </label>

          {!issueKey.trim() && (
            <label style={{ gridColumn: '1 / -1', display: 'flex', alignItems: 'center', gap: 8, fontSize: 12, color: '#42526e' }}>
              <input type="checkbox" checked={autoCreateCapa} onChange={(e) => setAutoCreateCapa(e.target.checked)} />
              <span>Automatically create and link a new Jira CAPA issue in this project</span>
            </label>
          )}

          <div style={{ gridColumn: '1 / -1', display: 'flex', justifyContent: 'flex-end', gap: 8, marginTop: 6 }}>
            <button className="rt-btn" type="button" disabled={busy} onClick={onClose}>Cancel</button>
            <button className="rt-btn rt-btn-primary" type="submit" disabled={busy}>
              Save Lot &amp; Sync Lineage
            </button>
          </div>
        </form>
      </div>
    </div>
  );
};
