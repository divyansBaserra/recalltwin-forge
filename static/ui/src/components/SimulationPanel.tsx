import React from 'react';
import { SimulationDelta } from '../types';

interface Props {
  targetLotId: string;
  simulation: SimulationDelta | null;
  busy: boolean;
  onSimulate: (scenario: 'QUARANTINE_NOW' | 'REROUTE_BACKUP' | 'DELAYED_RECALL') => void;
}

export const SimulationPanel: React.FC<Props> = ({ targetLotId, simulation, busy, onSimulate }) => {
  return (
    <div className="rt-card">
      <h3 style={{ marginTop: 0 }}>What-If Containment & Supplier Reroute Simulator</h3>
      <p style={{ fontSize: 13, color: '#5e6c84' }}>
        Deterministic SLA and recall-cost modeling for lot <strong>{targetLotId}</strong>.
      </p>
      <div className="rt-actions" style={{ marginBottom: 14 }}>
        <button
          className="rt-btn rt-btn-primary"
          disabled={busy}
          onClick={() => onSimulate('REROUTE_BACKUP')}
        >
          Simulate Backup Supplier Reroute
        </button>
        <button
          className="rt-btn"
          disabled={busy}
          onClick={() => onSimulate('QUARANTINE_NOW')}
        >
          Simulate Immediate Quarantine
        </button>
        <button
          className="rt-btn rt-btn-danger"
          disabled={busy}
          onClick={() => onSimulate('DELAYED_RECALL')}
        >
          Simulate 7-Day Delayed Action
        </button>
      </div>

      {simulation && (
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
            <div className="rt-kpi-value" style={{ color: simulation.savingsUsd >= 0 ? '#006644' : '#bf2600' }}>
              {simulation.savingsUsd >= 0 ? '+' : '-'}${Math.abs(simulation.savingsUsd).toLocaleString()} ({simulation.exposureReductionPct}%)
            </div>
          </div>
        </div>
      )}

      {simulation && (
        <div className="rt-banner" style={{ marginBottom: 0 }}>
          <strong>Outcome ({simulation.recommendedDisposition} | {simulation.capacityCoveragePct}% capacity coverage):</strong>{' '}
          {simulation.summary}
        </div>
      )}
    </div>
  );
};
