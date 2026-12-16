import React, { useState } from 'react';
import { PrecisionRecallTelemetry, SimulationDelta } from '../types';
import { formatDisposition } from '../utils/editorialFormat';
import { PrecisionExposureChart } from './PrecisionExposureChart';

interface Props {
  targetLotId: string;
  targetLotCode?: string;
  targetLotLabel?: string;
  delayDays: number;
  onDelayDaysChange: (days: number) => void;
  scopePct: number;
  onScopePctChange: (pct: number) => void;
  simulation: SimulationDelta | null;
  comparisons: SimulationDelta[];
  telemetry?: PrecisionRecallTelemetry | null;
  busy: boolean;
  onSimulate: (scenario: 'QUARANTINE_NOW' | 'REROUTE_BACKUP' | 'DELAYED_RECALL') => void;
}

const SCENARIO_LABELS: Record<SimulationDelta['scenario'], string> = {
  REROUTE_BACKUP: 'Switch to verified backup source',
  QUARANTINE_NOW: 'Hold deployments immediately',
  DELAYED_RECALL: 'Wait for scheduled update',
};

export const SimulationPanel: React.FC<Props> = ({
  targetLotId,
  targetLotCode,
  targetLotLabel,
  delayDays,
  onDelayDaysChange,
  scopePct,
  onScopePctChange,
  simulation,
  comparisons,
  telemetry,
  busy,
  onSimulate,
}) => {
  const [showModelingDetails, setShowModelingDetails] = useState<boolean>(false);
  const maxExposure = Math.max(1, ...comparisons.map((c) => Math.max(c.baselineExposureUsd, c.simulatedExposureUsd)));
  const pkgDisplay = targetLotLabel ?? targetLotCode ?? targetLotId;
  const bestOption = [...comparisons].sort((a, b) => a.simulatedExposureUsd - b.simulatedExposureUsd)[0];
  const hasBackupSource = comparisons.some((c) => Boolean(c.backupSupplierName));

  function formatOptionLabel(row: SimulationDelta): string {
    if (row.scenario === 'DELAYED_RECALL') return `Wait ${delayDays} days for update`;
    if (row.scenario === 'REROUTE_BACKUP' && !row.backupSupplierName) {
      return 'Hold with stock reallocation';
    }
    return SCENARIO_LABELS[row.scenario];
  }

  return (
    <div style={{ display: 'grid', gap: 16 }}>
      <div className="rt-card">
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', flexWrap: 'wrap', gap: 12 }}>
          <div>
            <h3 style={{ margin: 0, fontSize: 16, fontWeight: 500, color: 'var(--rt-ink)' }}>
              Compare response options for {pkgDisplay}
            </h3>
            <p className="rt-subtitle" style={{ margin: '4px 0 0' }}>
              Compare estimated service downtime impact across three release responses over a {delayDays}-day window ({scopePct}% service scope).
            </p>
          </div>
          <div className="rt-actions" style={{ gap: 8 }}>
            <button className="rt-btn rt-btn-primary" type="button" disabled={busy} onClick={() => onSimulate('REROUTE_BACKUP')}>
              {hasBackupSource ? 'Use backup source' : 'Hold & reallocate'}
            </button>
            <button className="rt-btn" type="button" disabled={busy} onClick={() => onSimulate('QUARANTINE_NOW')}>
              Hold deployments
            </button>
            <button className="rt-btn rt-btn-subtle-danger" type="button" disabled={busy} onClick={() => onSimulate('DELAYED_RECALL')}>
              Wait {delayDays} days
            </button>
          </div>
        </div>

        {bestOption && (
          <div className="rt-banner" style={{ marginTop: 14, marginBottom: simulation ? 14 : 0 }}>
            <strong style={{ color: 'var(--rt-ink)' }}>Lowest modeled impact:</strong>{' '}
            {formatOptionLabel(bestOption)}{' '}
            (${bestOption.simulatedExposureUsd.toLocaleString()} modeled risk
            {bestOption.savingsUsd >= 0
              ? `, saving $${bestOption.savingsUsd.toLocaleString()} vs. unmitigated baseline`
              : ''}).
          </div>
        )}

        {simulation && (
          <div style={{ display: 'grid', gap: 12 }}>
            <div className="rt-story-grid">
              <div className="rt-story-item">
                <div className="rt-story-label">Selected option outcome</div>
                <div className="rt-story-text">
                  <strong>{formatOptionLabel(simulation)}</strong>{' '}
                  — modeled risk ${simulation.simulatedExposureUsd.toLocaleString()} (vs. ${simulation.baselineExposureUsd.toLocaleString()} unmitigated baseline)
                </div>
              </div>
              <div className="rt-story-item">
                <div className="rt-story-label">Plain summary &amp; assumptions</div>
                <div className="rt-story-text">
                  {simulation.summary} ({formatDisposition(simulation.recommendedDisposition)} ·{' '}
                  {simulation.backupSupplierName
                    ? `${simulation.capacityCoveragePct}% backup coverage`
                    : 'no backup source on file (0% coverage)'})
                </div>
              </div>
            </div>
          </div>
        )}
      </div>

      {comparisons.length > 0 && (
        <div className="rt-card">
          <h3 style={{ marginTop: 0, marginBottom: 4, fontSize: 16, fontWeight: 500, color: 'var(--rt-ink)' }}>
            Side-by-side comparison
          </h3>
          <p className="rt-subtitle" style={{ margin: '0 0 12px' }}>
            Modeled estimates from tracked deployments, recorded service SLA rates, and configured backup capacity (illustrative — not measured production billing).
          </p>
          <div className="rt-table-scroll">
            <table className="rt-table">
              <thead>
                <tr>
                  <th>Response option</th>
                  <th>Estimated cost</th>
                  <th>Impact vs. no action</th>
                  <th>Backup coverage</th>
                  <th>Suggested decision</th>
                </tr>
              </thead>
              <tbody>
                {comparisons.map((row) => {
                  const barWidth = Math.max(8, Math.round((row.simulatedExposureUsd / maxExposure) * 100));
                  const positive = row.savingsUsd >= 0;
                  const barColor =
                    row.scenario === 'REROUTE_BACKUP'
                      ? 'var(--rt-positive)'
                      : row.scenario === 'QUARANTINE_NOW'
                        ? 'var(--rt-brand)'
                        : 'var(--rt-danger)';
                  const isBest = bestOption?.scenario === row.scenario;
                  const label = formatOptionLabel(row);
                  return (
                    <tr key={row.scenario}>
                      <td>
                        <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                          <span style={{ fontWeight: 500, color: 'var(--rt-ink)' }}>{label}</span>
                          {isBest && <span className="rt-badge rt-badge-CLEARED">Recommended</span>}
                        </div>
                        <div style={{ marginTop: 8, background: 'var(--rt-surface-neutral)', borderRadius: 4, height: 6, width: 208, overflow: 'hidden' }}>
                          <div
                            style={{
                              width: `${barWidth}%`,
                              height: '100%',
                              borderRadius: 4,
                              background: barColor,
                              transition: 'width 0.25s var(--rt-ease-out)',
                            }}
                          />
                        </div>
                      </td>
                      <td style={{ fontVariantNumeric: 'tabular-nums' }}>${row.simulatedExposureUsd.toLocaleString()}</td>
                      <td style={{ fontWeight: 500, fontVariantNumeric: 'tabular-nums', color: positive ? 'var(--rt-positive-ink)' : 'var(--rt-danger-ink)' }}>
                        {positive ? 'Saves ' : 'Adds '}${Math.abs(row.savingsUsd).toLocaleString()} ({row.exposureReductionPct}%)
                      </td>
                      <td style={{ fontVariantNumeric: 'tabular-nums' }}>
                        {row.backupSupplierName ? `${row.capacityCoveragePct}%` : 'No backup (0%)'}
                      </td>
                      <td>
                        <span
                          className={`rt-badge ${
                            row.scenario === 'REROUTE_BACKUP'
                              ? 'rt-badge-CLEARED'
                              : row.scenario === 'QUARANTINE_NOW'
                                ? 'rt-badge-AT_RISK'
                                : 'rt-badge-QUARANTINED'
                          }`}
                        >
                          {formatDisposition(row.recommendedDisposition)}
                        </span>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </div>
      )}

      <div className="rt-card">
        <div className="rt-disclosure-header">
          <div>
            <h3 style={{ margin: 0, fontSize: 16, fontWeight: 500, color: 'var(--rt-ink)' }}>
              Adjust assumptions &amp; cost curve
            </h3>
            <p className="rt-subtitle" style={{ margin: '4px 0 0' }}>
              Delay window ({delayDays} days) · Affected service coverage ({scopePct}%) · 30-day projection
            </p>
          </div>
          <button
            type="button"
            className="rt-btn rt-btn-compact"
            aria-expanded={showModelingDetails}
            onClick={() => setShowModelingDetails((prev) => !prev)}
          >
            {showModelingDetails ? 'Hide modeling controls' : 'Adjust assumptions'}
          </button>
        </div>

        {showModelingDetails && (
          <div style={{ marginTop: 16, display: 'grid', gap: 16 }}>
            <div style={{ display: 'flex', flexWrap: 'wrap', gap: 12 }}>
              <div style={{ minWidth: 220, flex: '1 1 240px', background: 'var(--rt-surface-sunken)', border: '1px solid var(--rt-border)', padding: '12px 16px', borderRadius: 8 }}>
                <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: 12, fontWeight: 500, color: 'var(--rt-ink)' }}>
                  <span>Response / patch delay window</span>
                  <span className="rt-mono-chip">{delayDays} {delayDays === 1 ? 'day' : 'days'}</span>
                </div>
                <input
                  type="range"
                  min={1}
                  max={30}
                  value={delayDays}
                  aria-label="Delay window days"
                  style={{ width: '100%', marginTop: 8, accentColor: '#0052cc' }}
                  onChange={(e) => onDelayDaysChange(Number(e.target.value))}
                />
              </div>
              <div style={{ minWidth: 220, flex: '1 1 240px', background: 'var(--rt-surface-sunken)', border: '1px solid var(--rt-border)', padding: '12px 16px', borderRadius: 8 }}>
                <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: 12, fontWeight: 500, color: 'var(--rt-ink)' }}>
                  <span>Affected service coverage</span>
                  <span className="rt-mono-chip">{scopePct}% services</span>
                </div>
                <input
                  type="range"
                  min={10}
                  max={100}
                  step={5}
                  value={scopePct}
                  aria-label="Deployment coverage percentage"
                  style={{ width: '100%', marginTop: 8, accentColor: '#16a34a' }}
                  onChange={(e) => onScopePctChange(Number(e.target.value))}
                />
              </div>
            </div>

            {telemetry && (
              <PrecisionExposureChart
                points={telemetry.exposureCurve}
                delayDays={delayDays}
                scopePct={scopePct}
                breakevenDelayDay={telemetry.breakevenDelayDay}
                fmea={telemetry.fmea}
              />
            )}
          </div>
        )}
      </div>
    </div>
  );
};
