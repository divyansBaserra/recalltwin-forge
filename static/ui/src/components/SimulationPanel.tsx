import React from 'react';
import { SimulationDelta } from '../types';

interface Props {
  targetLotId: string;
  simulation: SimulationDelta | null;
  comparisons: SimulationDelta[];
  busy: boolean;
  onSimulate: (scenario: 'QUARANTINE_NOW' | 'REROUTE_BACKUP' | 'DELAYED_RECALL') => void;
}

const SCENARIO_LABELS: Record<SimulationDelta['scenario'], string> = {
  REROUTE_BACKUP: 'Backup Supplier Reroute',
  QUARANTINE_NOW: 'Immediate Quarantine Hold',
  DELAYED_RECALL: '7-Day Delayed Action',
};

export const SimulationPanel: React.FC<Props> = ({ targetLotId, simulation, comparisons, busy, onSimulate }) => {
  const maxExposure = Math.max(1, ...comparisons.map((c) => Math.max(c.baselineExposureUsd, c.simulatedExposureUsd)));

  return (
    <div style={{ display: 'grid', gap: 12 }}>
      <div className="rt-card">
        <h3 style={{ marginTop: 0 }}>What-If Containment &amp; Supplier Reroute Simulator</h3>
        <p style={{ fontSize: 13, color: '#5e6c84' }}>
          Instant client-side SLA, capacity coverage, and NCR disposition modeling for lot <strong>{targetLotId}</strong> ($0 cloud compute).
        </p>
        <div className="rt-actions" style={{ marginBottom: 14 }}>
          <button className="rt-btn rt-btn-primary" disabled={busy} onClick={() => onSimulate('REROUTE_BACKUP')}>
            Focus: Backup Supplier Reroute
          </button>
          <button className="rt-btn" disabled={busy} onClick={() => onSimulate('QUARANTINE_NOW')}>
            Focus: Immediate Quarantine
          </button>
          <button className="rt-btn rt-btn-danger" disabled={busy} onClick={() => onSimulate('DELAYED_RECALL')}>
            Focus: 7-Day Delayed Action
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
              <strong>Outcome ({simulation.recommendedDisposition} | {simulation.capacityCoveragePct}% capacity coverage):</strong>{' '}
              {simulation.summary}
            </div>
          </>
        )}
      </div>

      {comparisons.length > 0 && (
        <div className="rt-card">
          <h3 style={{ marginTop: 0 }}>Side-by-Side Mitigation Tradeoff Matrix</h3>
          <table className="rt-table">
            <thead>
              <tr>
                <th>Scenario</th>
                <th>Simulated Exposure</th>
                <th>Net Delta</th>
                <th>Capacity</th>
                <th>NCR Disposition</th>
              </tr>
            </thead>
            <tbody>
              {comparisons.map((row) => {
                const barWidth = Math.max(8, Math.round((row.simulatedExposureUsd / maxExposure) * 100));
                const positive = row.savingsUsd >= 0;
                const barGrad =
                  row.scenario === 'REROUTE_BACKUP'
                    ? 'linear-gradient(90deg, #34c759, #248a3d)'
                    : row.scenario === 'QUARANTINE_NOW'
                      ? 'linear-gradient(90deg, #5ac8fa, #0071e3)'
                      : 'linear-gradient(90deg, #ff9500, #ff3b30)';
                const isOptimal = row.scenario === 'REROUTE_BACKUP' && positive;
                return (
                  <tr key={row.scenario}>
                    <td>
                      <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                        <strong>{SCENARIO_LABELS[row.scenario]}</strong>
                        {isOptimal && <span className="rt-badge rt-badge-CLEARED">Optimal</span>}
                      </div>
                      <div style={{ marginTop: 6, background: '#ececef', borderRadius: 999, height: 10, width: 210, overflow: 'hidden' }}>
                        <div
                          style={{
                            width: `${barWidth}%`,
                            height: '100%',
                            borderRadius: 999,
                            background: barGrad,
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
                    <td><span className="rt-badge rt-badge-AT_RISK">{row.recommendedDisposition}</span></td>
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
