import React from 'react';
import { PrecisionRecallTelemetry, SimulationDelta } from '../types';
import { formatDisposition } from '../utils/editorialFormat';
import { PrecisionExposureChart } from './PrecisionExposureChart';

interface Props {
  targetLotId: string;
  targetLotCode?: string;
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
  REROUTE_BACKUP: 'Switch to Fallback Mirror',
  QUARANTINE_NOW: 'Freeze Deployments Now',
  DELAYED_RECALL: 'Delay Patch',
};

export const SimulationPanel: React.FC<Props> = ({
  targetLotId,
  targetLotCode,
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
  const maxExposure = Math.max(1, ...comparisons.map((c) => Math.max(c.baselineExposureUsd, c.simulatedExposureUsd)));

  return (
    <div style={{ display: 'grid', gap: 16 }}>
      <div className="rt-card">
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: 12 }}>
          <div>
            <h3 style={{ margin: 0, fontSize: 16, fontWeight: 500, color: 'var(--rt-ink)' }}>
              Rollout &amp; mitigation impact model
            </h3>
            <p className="rt-subtitle">
              Model patch delay, deployment scope, and configured fallback capacity parameters for <span className="rt-mono-chip">{targetLotCode ?? targetLotId}</span>
            </p>
          </div>
          <div style={{ display: 'flex', flexWrap: 'wrap', gap: 12 }}>
            <div style={{ minWidth: 212, background: 'var(--rt-surface-sunken)', border: '1px solid var(--rt-border)', padding: '12px 16px', borderRadius: 8 }}>
              <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: 12, fontWeight: 500, color: 'var(--rt-ink)' }}>
                <span>Delay window</span>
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
            <div style={{ minWidth: 212, background: 'var(--rt-surface-sunken)', border: '1px solid var(--rt-border)', padding: '12px 16px', borderRadius: 8 }}>
              <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: 12, fontWeight: 500, color: 'var(--rt-ink)' }}>
                <span>Deployment coverage</span>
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
        </div>

        <div className="rt-actions" style={{ marginTop: 16, marginBottom: 16 }}>
          <button className="rt-btn rt-btn-primary" disabled={busy} onClick={() => onSimulate('REROUTE_BACKUP')}>
            Fallback Mirror
          </button>
          <button className="rt-btn" disabled={busy} onClick={() => onSimulate('QUARANTINE_NOW')}>
            Freeze Deploys
          </button>
          <button className="rt-btn rt-btn-subtle-danger" disabled={busy} onClick={() => onSimulate('DELAYED_RECALL')}>
            {delayDays}-Day Delay
          </button>
        </div>

        {simulation && (
          <>
            <div className="rt-grid-kpis">
              <div className="rt-stat-card">
                <div className="rt-kpi-label">Baseline exposure</div>
                <div className="rt-kpi-value">${simulation.baselineExposureUsd.toLocaleString()}</div>
              </div>
              <div className="rt-stat-card">
                <div className="rt-kpi-label">Simulated exposure</div>
                <div className="rt-kpi-value">${simulation.simulatedExposureUsd.toLocaleString()}</div>
              </div>
              <div className="rt-stat-card">
                <div className="rt-kpi-label">Net financial delta</div>
                <div className="rt-kpi-value" style={{ color: simulation.savingsUsd >= 0 ? 'var(--rt-positive-ink)' : 'var(--rt-danger-ink)' }}>
                  {simulation.savingsUsd >= 0 ? '+' : '-'}${Math.abs(simulation.savingsUsd).toLocaleString()} ({simulation.exposureReductionPct}%)
                </div>
              </div>
            </div>
            <div className="rt-banner" style={{ marginBottom: 0 }}>
              <span style={{ fontWeight: 500, color: 'var(--rt-ink)' }}>
                Outcome ({formatDisposition(simulation.recommendedDisposition)} · {simulation.capacityCoveragePct}% capacity):
              </span>{' '}
              {simulation.summary}
            </div>
          </>
        )}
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

      {comparisons.length > 0 && (
        <div className="rt-card">
          <h3 style={{ marginTop: 0, marginBottom: 12, fontSize: 16, fontWeight: 500, color: 'var(--rt-ink)' }}>
            Strategy comparison
          </h3>
          <div className="rt-table-scroll">
          <table className="rt-table">
            <thead>
              <tr>
                <th>Strategy</th>
                <th>Estimated cost</th>
                <th>vs. Unmitigated SLA risk</th>
                <th>Mirror capacity</th>
                <th>Recommended action</th>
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
                const isOptimal = row.scenario === 'REROUTE_BACKUP' && positive;
                const label =
                  row.scenario === 'DELAYED_RECALL' ? `Delay patch (${delayDays} days)` : SCENARIO_LABELS[row.scenario];
                return (
                  <tr key={row.scenario}>
                    <td>
                      <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                        <span style={{ fontWeight: 500, color: 'var(--rt-ink)' }}>{label}</span>
                        {isOptimal && <span className="rt-badge rt-badge-CLEARED">Optimal</span>}
                      </div>
                      <div style={{ marginTop: 8, background: 'var(--rt-surface-neutral)', borderRadius: 4, height: 6, width: 208, overflow: 'hidden' }}>
                        <div
                          style={{
                            width: `${barWidth}%`,
                            height: '100%',
                            borderRadius: 4,
                            background: barColor,
                            transition: 'width 0.35s cubic-bezier(0.22, 1, 0.36, 1)',
                          }}
                        />
                      </div>
                    </td>
                    <td style={{ fontVariantNumeric: 'tabular-nums' }}>${row.simulatedExposureUsd.toLocaleString()}</td>
                    <td style={{ fontWeight: 500, fontVariantNumeric: 'tabular-nums', color: positive ? 'var(--rt-positive-ink)' : 'var(--rt-danger-ink)' }}>
                      {positive ? '+' : '-'}${Math.abs(row.savingsUsd).toLocaleString()} ({row.exposureReductionPct}%)
                    </td>
                    <td style={{ fontVariantNumeric: 'tabular-nums' }}>{row.capacityCoveragePct}%</td>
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
    </div>
  );
};
