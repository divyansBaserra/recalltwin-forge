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
  REROUTE_BACKUP: 'Switch to Verified Mirror',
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
    <div style={{ display: 'grid', gap: 14 }}>
      <div className="rt-card">
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: 12 }}>
          <div>
            <h3 style={{ margin: 0, letterSpacing: '-0.015em', color: '#172b4d' }}>Outage &amp; Rollback Cost Simulator</h3>
            <p className="rt-subtitle">
              Model patch delay, deployment scope, and verified mirror fallback capacity for <span className="rt-mono-chip">{targetLotCode ?? targetLotId}</span>.
            </p>
          </div>
          <div style={{ display: 'flex', flexWrap: 'wrap', gap: 10 }}>
            <div style={{ minWidth: 210, background: '#f7f8f9', border: '1px solid rgba(9, 30, 66, 0.08)', padding: '9px 13px', borderRadius: 8 }}>
              <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: 12, fontWeight: 600 }}>
                <span>Delay Window</span>
                <span className="rt-mono-chip">{delayDays} {delayDays === 1 ? 'day' : 'days'}</span>
              </div>
              <input
                type="range"
                min={1}
                max={30}
                value={delayDays}
                aria-label="Delayed containment days"
                style={{ width: '100%', marginTop: 6, accentColor: '#0052cc' }}
                onChange={(e) => onDelayDaysChange(Number(e.target.value))}
              />
            </div>
            <div style={{ minWidth: 210, background: '#f7f8f9', border: '1px solid rgba(9, 30, 66, 0.08)', padding: '9px 13px', borderRadius: 8 }}>
              <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: 12, fontWeight: 600 }}>
                <span>Deployment Coverage</span>
                <span className="rt-mono-chip">{scopePct}% services</span>
              </div>
              <input
                type="range"
                min={10}
                max={100}
                step={5}
                value={scopePct}
                aria-label="Batch containment scope percentage"
                style={{ width: '100%', marginTop: 6, accentColor: '#1f845a' }}
                onChange={(e) => onScopePctChange(Number(e.target.value))}
              />
            </div>
          </div>
        </div>

        <div className="rt-actions" style={{ marginTop: 14, marginBottom: 14 }}>
          <button className="rt-btn rt-btn-primary" disabled={busy} onClick={() => onSimulate('REROUTE_BACKUP')}>
            Verified Mirror
          </button>
          <button className="rt-btn" disabled={busy} onClick={() => onSimulate('QUARANTINE_NOW')}>
            Freeze Deploys
          </button>
          <button className="rt-btn rt-btn-danger" disabled={busy} onClick={() => onSimulate('DELAYED_RECALL')}>
            {delayDays}-Day Delay
          </button>
        </div>

        {simulation && (
          <>
            <div className="rt-grid-kpis">
              <div className="rt-card">
                <div className="rt-kpi-label">Baseline Exposure</div>
                <div className="rt-kpi-value">${simulation.baselineExposureUsd.toLocaleString()}</div>
              </div>
              <div className="rt-card">
                <div className="rt-kpi-label">Simulated Exposure</div>
                <div className="rt-kpi-value">${simulation.simulatedExposureUsd.toLocaleString()}</div>
              </div>
              <div className="rt-card">
                <div className="rt-kpi-label">Net Financial Delta</div>
                <div className="rt-kpi-value" style={{ color: simulation.savingsUsd >= 0 ? '#1d7a36' : '#c92a22' }}>
                  {simulation.savingsUsd >= 0 ? '+' : '-'}${Math.abs(simulation.savingsUsd).toLocaleString()} ({simulation.exposureReductionPct}%)
                </div>
              </div>
            </div>
            <div className="rt-banner" style={{ marginBottom: 0 }}>
              <strong>Outcome ({formatDisposition(simulation.recommendedDisposition)} · {simulation.capacityCoveragePct}% capacity):</strong>{' '}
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
          <h3 style={{ marginTop: 0, color: '#172b4d' }}>Strategy Comparison</h3>
          <table className="rt-table">
            <thead>
              <tr>
                <th>Strategy</th>
                <th>Estimated Cost</th>
                <th>vs. Unmitigated SLA Risk</th>
                <th>Mirror Capacity</th>
                <th>Recommended Action</th>
              </tr>
            </thead>
            <tbody>
              {comparisons.map((row) => {
                const barWidth = Math.max(8, Math.round((row.simulatedExposureUsd / maxExposure) * 100));
                const positive = row.savingsUsd >= 0;
                const barColor =
                  row.scenario === 'REROUTE_BACKUP'
                    ? '#1f845a'
                    : row.scenario === 'QUARANTINE_NOW'
                      ? '#0052cc'
                      : '#c9372c';
                const isOptimal = row.scenario === 'REROUTE_BACKUP' && positive;
                const label =
                  row.scenario === 'DELAYED_RECALL' ? `Delay Patch (${delayDays} Days)` : SCENARIO_LABELS[row.scenario];
                return (
                  <tr key={row.scenario}>
                    <td>
                      <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                        <strong>{label}</strong>
                        {isOptimal && <span className="rt-badge rt-badge-CLEARED">Optimal</span>}
                      </div>
                      <div style={{ marginTop: 6, background: '#ececef', borderRadius: 999, height: 6, width: 210, overflow: 'hidden' }}>
                        <div
                          style={{
                            width: `${barWidth}%`,
                            height: '100%',
                            borderRadius: 999,
                            background: barColor,
                            transition: 'width 0.35s cubic-bezier(0.22, 1, 0.36, 1)',
                          }}
                        />
                      </div>
                    </td>
                    <td>${row.simulatedExposureUsd.toLocaleString()}</td>
                    <td style={{ fontWeight: 700, color: positive ? '#1d7a36' : '#c92a22' }}>
                      {positive ? '+' : '-'}${Math.abs(row.savingsUsd).toLocaleString()} ({row.exposureReductionPct}%)
                    </td>
                    <td>{row.capacityCoveragePct}%</td>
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
      )}
    </div>
  );
};
