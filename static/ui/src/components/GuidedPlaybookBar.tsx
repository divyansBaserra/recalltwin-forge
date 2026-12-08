import React, { useState } from 'react';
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
  const [collapsed, setCollapsed] = useState(false);
  const [copied, setCopied] = useState(false);

  const rovoPrompt = `Trace blast radius for ${lotCode}, compare backup reroute savings, and recommend an unloaded SME.`;

  async function handleCopyPrompt() {
    try {
      await navigator.clipboard.writeText(rovoPrompt);
      setCopied(true);
      setTimeout(() => setCopied(false), 2000);
    } catch {
      setCopied(false);
    }
  }

  if (collapsed) {
    return (
      <div style={{ display: 'flex', justifyContent: 'flex-end', marginBottom: 10 }}>
        <button className="rt-link-btn" type="button" onClick={() => setCollapsed(false)}>
          Show 3-Step Containment Guide
        </button>
      </div>
    );
  }

  return (
    <div className="rt-playbook">
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 8 }}>
        <div>
          <strong style={{ fontSize: 13, color: '#091e42' }}>
            Quick Containment Playbook ({lotCode})
          </strong>
          <span style={{ fontSize: 12, color: '#44546f', marginLeft: 8 }}>
            Follow these 3 steps to isolate defects and unlock Jira + Confluence + Rovo automation
          </span>
        </div>
        <button className="rt-link-btn" type="button" onClick={() => setCollapsed(true)}>
          Hide Guide
        </button>
      </div>

      <div className="rt-playbook-grid">
        <div className="rt-playbook-step">
          <div>
            <div className="rt-step-head">
              <span className="rt-step-circle">1</span>
              <div className="rt-step-num">Inspect Blast Radius</div>
            </div>
            <div className="rt-step-desc" style={{ marginTop: 6 }}>
              {unitsAtRisk.toLocaleString()} units across {assemblyCount} regulated assemblies. Click any graph node or adjust Hop Depth.
            </div>
          </div>
          <button className="rt-btn" type="button" onClick={() => onJumpTab('GRAPH')}>
            Open Dependency Map
          </button>
        </div>

        <div className="rt-playbook-step">
          <div>
            <div className="rt-step-head">
              <span className="rt-step-circle">2</span>
              <div className="rt-step-num">Compare Reroute Savings</div>
            </div>
            <div className="rt-step-desc" style={{ marginTop: 6 }}>
              {bestScenario && bestScenario.savingsUsd > 0
                ? `Backup reroute saves $${bestScenario.savingsUsd.toLocaleString()} (${bestScenario.exposureReductionPct}% risk drop).`
                : 'Model quarantine vs backup supplier cost before holding shipment.'}
            </div>
          </div>
          <button className="rt-btn rt-btn-primary" type="button" onClick={onFocusReroute}>
            View Cost Tradeoff Matrix
          </button>
        </div>

        <div className="rt-playbook-step">
          <div>
            <div className="rt-step-head">
              <span className="rt-step-circle">3</span>
              <div className="rt-step-num">Route SME &amp; Ask Rovo</div>
            </div>
            <div className="rt-step-desc" style={{ marginTop: 6 }}>
              {topSmeName
                ? `Lowest-load lead: ${topSmeName}. Assign CAPA ticket or ask RecallTwin CAPA Agent in Rovo.`
                : 'Assign least-loaded engineer and query RecallTwin CAPA Agent in Rovo Chat.'}
            </div>
          </div>
          <div className="rt-actions">
            <button className="rt-btn" type="button" onClick={() => onJumpTab('TWG')}>
              Assign SME Lead
            </button>
            <button className="rt-btn" type="button" onClick={() => void handleCopyPrompt()}>
              {copied ? 'Prompt Copied' : 'Copy Rovo Prompt'}
            </button>
          </div>
        </div>
      </div>
    </div>
  );
};
