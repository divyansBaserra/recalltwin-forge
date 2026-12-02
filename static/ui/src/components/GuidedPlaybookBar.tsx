import React, { useEffect, useRef, useState } from 'react';
import { SimulationDelta } from '../types';

interface Props {
  lotCode: string;
  unitsAtRisk: number;
  assemblyCount: number;
  bestScenario?: SimulationDelta;
  topSmeName?: string;
  onJumpTab: (tab: 'GRAPH' | 'SIMULATOR' | 'TWG' | 'AUDIT') => void;
  onFocusReroute: () => void;
}

export const GuidedPlaybookBar: React.FC<Props> = ({
  lotCode,
  unitsAtRisk,
  assemblyCount,
  bestScenario,
  topSmeName,
  onJumpTab,
  onFocusReroute,
}) => {
  const [expanded, setExpanded] = useState(false);
  const [copyState, setCopyState] = useState<'IDLE' | 'COPIED' | 'FAILED'>('IDLE');
  const timerRef = useRef<number | null>(null);

  useEffect(() => {
    return () => {
      if (timerRef.current !== null) {
        window.clearTimeout(timerRef.current);
      }
    };
  }, []);

  const rovoPrompt = `Trace blast radius for ${lotCode}, compare backup reroute savings, and recommend an unloaded SME.`;

  async function handleCopyPrompt() {
    if (timerRef.current !== null) {
      window.clearTimeout(timerRef.current);
    }
    try {
      await navigator.clipboard.writeText(rovoPrompt);
      setCopyState('COPIED');
    } catch {
      setCopyState('FAILED');
    }
    timerRef.current = window.setTimeout(() => setCopyState('IDLE'), 2200);
  }

  return (
    <div className="rt-playbook">
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: 10 }}>
        <div style={{ display: 'flex', alignItems: 'center', flexWrap: 'wrap', gap: 10 }}>
          <strong style={{ fontSize: 13.5, letterSpacing: '-0.015em', color: '#1d1d1f' }}>
            Containment Protocol · {lotCode}
          </strong>
          <span style={{ fontSize: 12.5, color: '#6e6e73' }}>
            {unitsAtRisk.toLocaleString()} units · {assemblyCount} {assemblyCount === 1 ? 'assembly' : 'assemblies'}
            {bestScenario && bestScenario.savingsUsd > 0
              ? ` · Backup reroute saves $${bestScenario.savingsUsd.toLocaleString()}`
              : ''}
          </span>
        </div>
        <div className="rt-actions">
          <button className="rt-btn" type="button" onClick={onFocusReroute}>
            Model Reroute
          </button>
          <button className="rt-btn" type="button" onClick={() => void handleCopyPrompt()}>
            {copyState === 'COPIED' ? 'Prompt Copied' : copyState === 'FAILED' ? 'Clipboard Blocked' : 'Brief Rovo'}
          </button>
          <button className="rt-link-btn" type="button" onClick={() => setExpanded(!expanded)}>
            {expanded ? 'Hide Steps' : '3-Step Playbook'}
          </button>
        </div>
      </div>

      {expanded && (
        <div className="rt-playbook-grid" style={{ marginTop: 12 }}>
          <div className="rt-playbook-step">
            <div>
              <div className="rt-step-head">
                <span className="rt-step-circle">1</span>
                <div className="rt-step-num">Trace Exposure</div>
              </div>
              <div className="rt-step-desc" style={{ marginTop: 6 }}>
                Inspect every upstream batch and downstream assembly inside {lotCode}.
              </div>
            </div>
            <button className="rt-btn" type="button" onClick={() => onJumpTab('GRAPH')}>
              Inspect Lineage
            </button>
          </div>

          <div className="rt-playbook-step">
            <div>
              <div className="rt-step-head">
                <span className="rt-step-circle">2</span>
                <div className="rt-step-num">Compare Reroute</div>
              </div>
              <div className="rt-step-desc" style={{ marginTop: 6 }}>
                {bestScenario && bestScenario.savingsUsd > 0
                  ? `Secondary sourcing cuts total recall liability by ${bestScenario.exposureReductionPct}%.`
                  : 'Evaluate quarantine vs. backup capacity before halting shipment.'}
              </div>
            </div>
            <button className="rt-btn rt-btn-primary" type="button" onClick={onFocusReroute}>
              Open Simulator
            </button>
          </div>

          <div className="rt-playbook-step">
            <div>
              <div className="rt-step-head">
                <span className="rt-step-circle">3</span>
                <div className="rt-step-num">Dispatch Lead</div>
              </div>
              <div className="rt-step-desc" style={{ marginTop: 6 }}>
                {topSmeName
                  ? `Lowest active load: ${topSmeName}. Assign CAPA gate or brief Rovo.`
                  : 'Route containment tasks to your lowest-load specialist.'}
              </div>
            </div>
            <button className="rt-btn" type="button" onClick={() => onJumpTab('TWG')}>
              Route Lead
            </button>
          </div>
        </div>
      )}
    </div>
  );
};
