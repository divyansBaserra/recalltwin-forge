import React, { useMemo, useState } from 'react';
import {
  AdvisoryRecord,
  BlastRadiusResult,
  ComponentLot,
  PackageFindingRecord,
  PackageIdentityRecord,
  PrecisionRecallTelemetry,
  SimulationDelta,
  VulnerabilityGatePolicy,
} from '../types';
import { formatDisposition } from '../utils/editorialFormat';
import {
  describeScenarioPlainOutcome,
  SimulatedGateReasonItem,
  simulateReleaseGateEvaluation,
} from '../utils/gateSimulation';
import { PrecisionExposureChart } from './PrecisionExposureChart';

interface Props {
  targetLotId: string;
  targetLot?: ComponentLot | null;
  targetLotCode?: string;
  targetLotLabel?: string;
  blast?: BlastRadiusResult | null;
  packageIdentities?: PackageIdentityRecord[];
  advisories?: AdvisoryRecord[];
  packageFindings?: PackageFindingRecord[];
  findingsTruncated?: boolean;
  vulnerabilityPolicy?: VulnerabilityGatePolicy;
  vulnerabilityPolicyCorrupt?: boolean;
  vulnerabilityPolicyError?: string;
  linkedIssueKeys?: string[];
  delayDays: number;
  onDelayDaysChange: (days: number) => void;
  scopePct: number;
  onScopePctChange: (pct: number) => void;
  simulation: SimulationDelta | null;
  simulationError?: string | null;
  comparisons: SimulationDelta[];
  telemetry?: PrecisionRecallTelemetry | null;
  busy: boolean;
  onSimulate: (scenario: 'QUARANTINE_NOW' | 'REROUTE_BACKUP' | 'DELAYED_RECALL') => void;
  onInspectFinding?: (finding: PackageFindingRecord, lotCode?: string) => void;
  onOpenPolicySettings?: () => void;
  onInspectRelease?: () => void;
}

const SCENARIO_LABELS: Record<SimulationDelta['scenario'], string> = {
  REROUTE_BACKUP: 'Switch to verified backup source',
  QUARANTINE_NOW: 'Hold deployments immediately',
  DELAYED_RECALL: 'Wait for scheduled update',
};

function conditionBadgeClass(outcome: 'BLOCKING' | 'WARNING' | 'PASSED' | 'INFO'): string {
  if (outcome === 'BLOCKING') return 'rt-badge-QUARANTINED';
  if (outcome === 'WARNING') return 'rt-badge-AT_RISK';
  if (outcome === 'PASSED') return 'rt-badge-CLEARED';
  return 'rt-badge-INFO';
}

export const SimulationPanel: React.FC<Props> = ({
  targetLotId,
  targetLot,
  targetLotCode,
  targetLotLabel,
  blast = null,
  packageIdentities = [],
  advisories = [],
  packageFindings = [],
  findingsTruncated = false,
  vulnerabilityPolicy,
  vulnerabilityPolicyCorrupt = false,
  vulnerabilityPolicyError,
  linkedIssueKeys = [],
  delayDays,
  onDelayDaysChange,
  scopePct,
  onScopePctChange,
  simulation,
  simulationError = null,
  comparisons,
  telemetry,
  busy,
  onSimulate,
  onInspectFinding,
  onOpenPolicySettings,
  onInspectRelease,
}) => {
  const [showModelingDetails, setShowModelingDetails] = useState<boolean>(false);
  const [showAllInfoChecks, setShowAllInfoChecks] = useState<boolean>(false);

  const gateEval = useMemo(
    () =>
      simulateReleaseGateEvaluation({
        targetLot: targetLot ?? null,
        blast,
        packageIdentities,
        advisories,
        packageFindings,
        findingsTruncated,
        vulnerabilityPolicy,
        vulnerabilityPolicyCorrupt,
        vulnerabilityPolicyError,
        linkedIssueKeys,
      }),
    [
      targetLot,
      blast,
      packageIdentities,
      advisories,
      packageFindings,
      findingsTruncated,
      vulnerabilityPolicy,
      vulnerabilityPolicyCorrupt,
      vulnerabilityPolicyError,
      linkedIssueKeys,
    ],
  );

  const maxExposure = Math.max(1, ...comparisons.map((c) => Math.max(c.baselineExposureUsd, c.simulatedExposureUsd)));
  const pkgDisplay = gateEval?.releaseLabel ?? targetLotLabel ?? targetLotCode ?? targetLotId;
  const bestOption = [...comparisons].sort((a, b) => a.simulatedExposureUsd - b.simulatedExposureUsd)[0];
  const hasBackupSource = comparisons.some((c) => Boolean(c.backupSupplierName));

  function formatOptionLabel(row: SimulationDelta): string {
    if (row.scenario === 'DELAYED_RECALL') return `Wait ${delayDays} days for update`;
    if (row.scenario === 'REROUTE_BACKUP' && !row.backupSupplierName) {
      return 'Hold with stock reallocation';
    }
    return SCENARIO_LABELS[row.scenario];
  }

  function handleReasonAction(item: SimulatedGateReasonItem) {
    if (item.actionTarget === 'FINDING' && item.finding && onInspectFinding) {
      onInspectFinding(item.finding, item.lotCode);
      return;
    }
    if (item.actionTarget === 'POLICY' && onOpenPolicySettings) {
      onOpenPolicySettings();
      return;
    }
    if (item.actionTarget === 'RELEASE' && onInspectRelease) {
      onInspectRelease();
    }
  }

  if (!targetLotId && !targetLot) {
    return (
      <div className="rt-card" style={{ display: 'grid', gap: 10 }}>
        <h3 style={{ margin: 0, fontSize: 16, fontWeight: 600, color: 'var(--rt-ink)' }}>
          No release selected to simulate
        </h3>
        <p className="rt-subtitle" style={{ margin: 0 }}>
          Select a package release first to preview whether it would pass a Jira release gate and compare fix options.
        </p>
        {onInspectRelease && (
          <div>
            <button type="button" className="rt-btn rt-btn-compact" onClick={onInspectRelease}>
              Back to releases
            </button>
          </div>
        )}
      </div>
    );
  }

  if (!targetLot || !gateEval) {
    return (
      <div style={{ display: 'grid', gap: 14 }} aria-busy={busy}>
        <div className="rt-banner" role="status" style={{ marginBottom: 0 }}>
          <strong>Simulation preview only:</strong> checking gate conditions or comparing options never changes release status, Jira issues, or audit logs.
        </div>
        <div className="rt-card" style={{ display: 'grid', gap: 10 }}>
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
            <h3 style={{ margin: 0, fontSize: 16, fontWeight: 600, color: 'var(--rt-ink)' }}>
              Release details unavailable for simulation
            </h3>
            <span className="rt-badge rt-badge-NEUTRAL">Indeterminate</span>
          </div>
          <p className="rt-subtitle" style={{ margin: 0 }}>
            {targetLotLabel ?? targetLotCode ?? targetLotId} could not be matched to a loaded release record in this project. Gate clearance cannot be confirmed and fails closed until an active release is loaded.
          </p>
          {onInspectRelease && (
            <div>
              <button type="button" className="rt-btn rt-btn-compact" onClick={onInspectRelease}>
                Back to releases
              </button>
            </div>
          )}
        </div>
      </div>
    );
  }

  const verdictBannerClass =
    gateEval.verdict === 'BLOCKED' || gateEval.verdict === 'INDETERMINATE'
      ? 'rt-sim-verdict rt-sim-verdict-blocked'
      : gateEval.verdict === 'WARN'
        ? 'rt-sim-verdict rt-sim-verdict-warn'
        : 'rt-sim-verdict rt-sim-verdict-pass';

  const verdictBadgeClass =
    gateEval.verdict === 'BLOCKED' || gateEval.verdict === 'INDETERMINATE'
      ? 'rt-badge-QUARANTINED'
      : gateEval.verdict === 'WARN'
        ? 'rt-badge-AT_RISK'
        : 'rt-badge-CLEARED';

  const verdictBadgeText =
    gateEval.verdict === 'INDETERMINATE'
      ? 'Indeterminate · Blocked'
      : gateEval.verdict === 'BLOCKED'
        ? 'Blocked'
        : gateEval.verdict === 'WARN'
          ? 'Warning only'
          : 'Would pass';

  const statusPillClass =
    gateEval?.releaseStatusLabel === 'On hold'
      ? 'rt-badge-QUARANTINED'
      : gateEval?.releaseStatusLabel === 'Needs review'
        ? 'rt-badge-AT_RISK'
        : 'rt-badge-CLEARED';

  return (
    <div style={{ display: 'grid', gap: 14 }} aria-busy={busy}>
      {/* UNMISTAKABLE READ-ONLY SIMULATION NOTICE */}
      <div className="rt-banner" role="status" style={{ marginBottom: 0 }}>
        <strong>Simulation preview only:</strong> checking gate conditions or comparing options never changes release status, Jira issues, or audit logs.
      </div>

      {busy && (
        <div className="rt-banner" role="status" style={{ marginBottom: 0 }}>
          Evaluating release gate rules and modeled response impact...
        </div>
      )}

      {simulationError && (
        <div className="rt-banner rt-banner-error" role="alert" style={{ marginBottom: 0 }}>
          {simulationError}
        </div>
      )}

      {/* RELEASE GATE SIMULATION VERDICT & ACTIONABILITY */}
      {gateEval && (
        <div className="rt-card" style={{ display: 'grid', gap: 14 }}>
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', flexWrap: 'wrap', gap: 10 }}>
            <div style={{ display: 'grid', gap: 4 }}>
              <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                <h3 style={{ margin: 0, fontSize: 16, fontWeight: 600, color: 'var(--rt-ink)' }}>
                  Simulated gate check: {gateEval.releaseLabel}
                </h3>
                <span className={`rt-badge ${statusPillClass}`}>{gateEval.releaseStatusLabel}</span>
              </div>
              <div style={{ fontSize: 12.5, color: 'var(--rt-ink-muted)', display: 'flex', flexWrap: 'wrap', gap: 8 }}>
                <span>
                  {gateEval.linkedIssueKeys.length > 0
                    ? `Linked Jira: ${gateEval.linkedIssueKeys.join(', ')}`
                    : 'No Jira issue linked'}
                </span>
                <span aria-hidden="true">·</span>
                <span>
                  {gateEval.affectedServiceCount} {gateEval.affectedServiceCount === 1 ? 'service' : 'services'} in scope
                </span>
                <span aria-hidden="true">·</span>
                <span>
                  {gateEval.checkedPackageCount} {gateEval.checkedPackageCount === 1 ? 'package' : 'packages'} evaluated
                </span>
              </div>
            </div>
            <div className="rt-actions" style={{ gap: 8 }}>
              {onOpenPolicySettings && (
                <button type="button" className="rt-btn rt-btn-compact" onClick={onOpenPolicySettings}>
                  Open policy settings
                </button>
              )}
              {onInspectRelease && (
                <button type="button" className="rt-btn rt-btn-compact" onClick={onInspectRelease}>
                  Inspect release
                </button>
              )}
            </div>
          </div>

          <div className={verdictBannerClass} role="region" aria-label="Simulated release gate outcome">
            <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
              <span className={`rt-badge ${verdictBadgeClass}`}>{verdictBadgeText}</span>
              <strong style={{ fontSize: 14, color: 'var(--rt-ink)' }}>{gateEval.headline}</strong>
            </div>
            <div style={{ fontSize: 13, color: 'var(--rt-ink-subtle)' }}>{gateEval.summary}</div>
            <div style={{ fontSize: 12.5, color: 'var(--rt-ink)' }}>
              <strong>What to do next:</strong> {gateEval.recommendedNextStep}
            </div>
          </div>

          <div className="rt-sim-conditions-grid" aria-label="Gate conditions checked">
            {gateEval.conditions.map((cond) => (
              <div key={cond.id} className="rt-sim-condition-card">
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 8 }}>
                  <span style={{ fontSize: 12.5, fontWeight: 600, color: 'var(--rt-ink)' }}>{cond.label}</span>
                  <span className={`rt-badge ${conditionBadgeClass(cond.outcome)}`}>{cond.badgeLabel}</span>
                </div>
                <div style={{ fontSize: 12, color: 'var(--rt-ink-muted)', marginTop: 4 }}>{cond.detail}</div>
              </div>
            ))}
          </div>

          {gateEval.blockingItems.length > 0 && (
            <div style={{ display: 'grid', gap: 8 }}>
              <div style={{ fontSize: 12.5, fontWeight: 600, color: 'var(--rt-danger-ink)' }}>
                Blocking conditions ({gateEval.blockingItems.length})
              </div>
              <div className="rt-sim-reason-list">
                {gateEval.blockingItems.map((item) => (
                  <div key={item.id} className="rt-sim-reason-item rt-sim-reason-blocking">
                    <div>
                      <div style={{ fontSize: 13, fontWeight: 600, color: 'var(--rt-ink)' }}>{item.title}</div>
                      <div style={{ fontSize: 12, color: 'var(--rt-ink-subtle)', marginTop: 2 }}>{item.detail}</div>
                    </div>
                    {item.actionLabel && (
                      <button
                        type="button"
                        className="rt-link-btn"
                        style={{ fontSize: 12.5, flexShrink: 0 }}
                        onClick={() => handleReasonAction(item)}
                      >
                        {item.actionLabel}
                      </button>
                    )}
                  </div>
                ))}
              </div>
            </div>
          )}

          {gateEval.warningItems.length > 0 && (
            <div style={{ display: 'grid', gap: 8 }}>
              <div style={{ fontSize: 12.5, fontWeight: 600, color: 'var(--rt-warning-ink)' }}>
                Warnings — non-blocking ({gateEval.warningItems.length})
              </div>
              <div className="rt-sim-reason-list">
                {gateEval.warningItems.map((item) => (
                  <div key={item.id} className="rt-sim-reason-item rt-sim-reason-warning">
                    <div>
                      <div style={{ fontSize: 13, fontWeight: 600, color: 'var(--rt-ink)' }}>{item.title}</div>
                      <div style={{ fontSize: 12, color: 'var(--rt-ink-subtle)', marginTop: 2 }}>{item.detail}</div>
                    </div>
                    {item.actionLabel && (
                      <button
                        type="button"
                        className="rt-link-btn"
                        style={{ fontSize: 12.5, flexShrink: 0 }}
                        onClick={() => handleReasonAction(item)}
                      >
                        {item.actionLabel}
                      </button>
                    )}
                  </div>
                ))}
              </div>
            </div>
          )}

          {gateEval.informationalItems.length > 0 && (
            <div>
              <button
                type="button"
                className="rt-link-btn"
                style={{ fontSize: 12.5 }}
                aria-expanded={showAllInfoChecks}
                onClick={() => setShowAllInfoChecks((prev) => !prev)}
              >
                {showAllInfoChecks
                  ? 'Hide informational checks'
                  : `View informational checks (${gateEval.informationalItems.length})`}
              </button>
              {showAllInfoChecks && (
                <div className="rt-sim-reason-list" style={{ marginTop: 8 }}>
                  {gateEval.informationalItems.map((item) => (
                    <div key={item.id} className="rt-sim-reason-item">
                      <div>
                        <div style={{ fontSize: 12.5, fontWeight: 600, color: 'var(--rt-ink)' }}>{item.title}</div>
                        <div style={{ fontSize: 12, color: 'var(--rt-ink-muted)', marginTop: 2 }}>{item.detail}</div>
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </div>
          )}
        </div>
      )}

      {/* RESPONSE OPTIONS COMPARISON */}
      <div className="rt-card">
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', flexWrap: 'wrap', gap: 12 }}>
          <div>
            <h3 style={{ margin: 0, fontSize: 16, fontWeight: 500, color: 'var(--rt-ink)' }}>
              Fix options for {pkgDisplay}
            </h3>
            <p className="rt-subtitle" style={{ margin: '4px 0 0' }}>
              Compare estimated business impact across three response options over a {delayDays}-day window ({scopePct}% affected services).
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
            <strong style={{ color: 'var(--rt-ink)' }}>Lowest estimated impact:</strong>{' '}
            {formatOptionLabel(bestOption)}{' '}
            (${bestOption.simulatedExposureUsd.toLocaleString()} estimated risk
            {bestOption.savingsUsd >= 0
              ? `, saving $${bestOption.savingsUsd.toLocaleString()} vs. taking no action`
              : ''}).
          </div>
        )}

        {simulation && (
          <div style={{ display: 'grid', gap: 12 }}>
            <div className="rt-story-grid">
              <div className="rt-story-item">
                <div className="rt-story-label">Simulated response outcome</div>
                <div className="rt-story-text">
                  <strong>{formatOptionLabel(simulation)}</strong>{' '}
                  — estimated risk ${simulation.simulatedExposureUsd.toLocaleString()} (compared to ${simulation.baselineExposureUsd.toLocaleString()} without mitigation)
                </div>
              </div>
              <div className="rt-story-item">
                <div className="rt-story-label">What this option means</div>
                <div className="rt-story-text">
                  {describeScenarioPlainOutcome(simulation, delayDays)}{' '}
                  ({formatDisposition(simulation.recommendedDisposition)} ·{' '}
                  {simulation.backupSupplierName
                    ? `${simulation.capacityCoveragePct}% backup coverage`
                    : 'no backup source on file (0% coverage)'})
                </div>
              </div>
            </div>
            <details style={{ fontSize: 12, color: 'var(--rt-ink-subtle)' }}>
              <summary style={{ cursor: 'pointer', fontWeight: 500 }}>Technical modeling details</summary>
              <div style={{ marginTop: 6 }}>
                {simulation.summary}
              </div>
            </details>
          </div>
        )}
      </div>

      {comparisons.length > 0 ? (
        <div className="rt-card">
          <h3 style={{ marginTop: 0, marginBottom: 4, fontSize: 16, fontWeight: 500, color: 'var(--rt-ink)' }}>
            Side-by-side comparison
          </h3>
          <p className="rt-subtitle" style={{ margin: '0 0 12px' }}>
            Modeled estimates from tracked deployments, service downtime rates, and backup capacity (preview only — not actual billing).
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
      ) : (
        <div className="rt-card" style={{ fontSize: 13, color: 'var(--rt-ink-muted)' }}>
          No side-by-side financial comparison is available until this release is linked to service or deployment data.
        </div>
      )}

      <div className="rt-card">
        <div className="rt-disclosure-header">
          <div>
            <h3 style={{ margin: 0, fontSize: 16, fontWeight: 500, color: 'var(--rt-ink)' }}>
              Adjust assumptions &amp; cost projection
            </h3>
            <p className="rt-subtitle" style={{ margin: '4px 0 0' }}>
              Patch delay ({delayDays} days) · Affected services ({scopePct}%) · 30-day estimate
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
