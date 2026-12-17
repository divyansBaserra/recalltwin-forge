import React, { useState } from 'react';
import {
  BlastRadiusResult,
  ComponentLot,
  DashboardState,
  PackageIdentityRecord,
  SbomDocumentRecord,
  Supplier,
} from '../types';
import {
  formatLotStatus,
  formatPackageDisplayName,
  formatPackageRegistryLabel,
  formatSourceVerification,
} from '../utils/editorialFormat';
import { resolveIssueGatePresentation } from '../utils/issueGateDisplay';
import {
  getContextualHoldAction,
  ISSUE_PANEL_GATE_SCOPE_NOTE,
} from '../utils/navigationModel';
import { TechnicalDetailsDisclosure } from './TechnicalDetailsDisclosure';

interface Props {
  state: DashboardState;
  currentLot?: ComponentLot;
  currentIdentity?: PackageIdentityRecord;
  currentSupplier?: Supplier;
  blast: BlastRadiusResult | null;
  identityByLotId: ReadonlyMap<string, PackageIdentityRecord>;
  sbomsById: ReadonlyMap<string, SbomDocumentRecord>;
  linkLotId: string;
  onChangeLinkLotId: (lotId: string) => void;
  onLinkCurrentIssue: () => Promise<void>;
  confirmHoldAction: 'QUARANTINED' | 'CLEARED' | null;
  onSetConfirmHoldAction: (target: 'QUARANTINED' | 'CLEARED' | null) => void;
  onStatusChange: (status: 'QUARANTINED' | 'CLEARED') => Promise<void>;
  onAssignLead: (accountId: string, displayName: string, rationale: string, issueKey: string) => Promise<void>;
  onPublishSummary: () => Promise<void>;
  onSeedDemo: (confirmReset: boolean) => Promise<void>;
  onOpenSafeUrl: (url?: string) => Promise<void>;
  busy: boolean;
  errorMsg: string | null;
  notice: { text: string; linkUrl?: string; linkLabel?: string } | null;
}

export const JiraIssuePanel: React.FC<Props> = ({
  state,
  currentLot,
  currentIdentity,
  currentSupplier,
  blast,
  identityByLotId,
  sbomsById,
  linkLotId,
  onChangeLinkLotId,
  onLinkCurrentIssue,
  confirmHoldAction,
  onSetConfirmHoldAction,
  onStatusChange,
  onAssignLead,
  onPublishSummary,
  onSeedDemo,
  onOpenSafeUrl,
  busy,
  errorMsg,
  notice,
}) => {
  const [showMoreActions, setShowMoreActions] = useState<boolean>(false);
  const [showLinkSwitcher, setShowLinkSwitcher] = useState<boolean>(false);

  const lots = state.dataset.lots;
  const hasWorkspaceData =
    lots.length > 0 || state.dataset.suppliers.length > 0 || state.dataset.assemblies.length > 0;
  const gateView = resolveIssueGatePresentation(state.releaseGateEvaluation);
  const topSme = state.twg.rankedSmes[0];

  const currentLotLabel = currentLot
    ? formatPackageDisplayName(currentLot, currentIdentity)
    : 'Linked package release';
  const sourceVer = formatSourceVerification(currentIdentity);
  const registryLabel = formatPackageRegistryLabel(currentIdentity, currentSupplier);
  const issueHold = getContextualHoldAction(currentLot?.status);

  const needsReleaseConfirm =
    issueHold.targetStatus === 'CLEARED' &&
    ((gateView.vulnerabilityCounts?.affected ?? 0) > 0 ||
      (gateView.vulnerabilityCounts?.unknown ?? 0) > 0);

  const toneClass =
    gateView.badgeClass === 'rt-badge-QUARANTINED'
      ? 'rt-issue-status-BLOCKED'
      : gateView.badgeClass === 'rt-badge-CLEARED'
        ? 'rt-issue-status-CLEARED'
        : 'rt-issue-status-REVIEW';

  const policySummary = gateView.policyCorrupt
    ? 'Policy error (failing closed)'
    : gateView.policyMode === 'ENFORCE_POLICY'
      ? 'Block releases'
      : 'Warn only';

  const statusLozenge =
    currentLot?.status === 'QUARANTINED' || gateView.badgeClass === 'rt-badge-QUARANTINED'
      ? { className: 'rt-badge-QUARANTINED', label: 'On hold' }
      : currentLot?.status === 'AT_RISK' || gateView.badgeClass === 'rt-badge-AT_RISK'
        ? { className: 'rt-badge-AT_RISK', label: 'Needs review' }
        : { className: 'rt-badge-CLEARED', label: 'Ready' };

  const holdButtonLabel = issueHold.targetStatus === 'CLEARED' ? 'Remove hold' : 'Put on hold';

  return (
    <div className="rt-issue-shell">
      {errorMsg && <div className="rt-banner rt-banner-error" role="alert" style={{ marginBottom: 0 }}>{errorMsg}</div>}
      {notice && (
        <div className="rt-banner" role="status" style={{ marginBottom: 0, display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 8 }}>
          <span>{notice.text}</span>
          {notice.linkUrl && (
            <button type="button" className="rt-link-btn" onClick={() => void onOpenSafeUrl(notice.linkUrl)}>
              {notice.linkLabel ?? 'Open'}
            </button>
          )}
        </div>
      )}

      {lots.length === 0 ? (
        <div className="rt-empty" style={{ padding: '20px 14px' }}>
          <p style={{ margin: '0 0 6px', fontSize: 13, fontWeight: 500, color: 'var(--rt-ink)' }}>
            {hasWorkspaceData
              ? 'This project contains partial workspace records without package releases.'
              : 'No package releases registered in RecallTwin yet.'}
          </p>
          <p style={{ margin: '0 0 12px', fontSize: 12, color: 'var(--rt-ink-subtle)' }}>
            Open RecallTwin to import an SBOM or register a package release.
          </p>
          <button
            type="button"
            className="rt-btn rt-btn-compact"
            disabled={busy}
            onClick={() => void onSeedDemo(hasWorkspaceData)}
          >
            {hasWorkspaceData ? 'Reset & Load Demo Dataset' : 'Load Demo Dataset (4 sample packages)'}
          </button>
        </div>
      ) : !state.issueLinked && state.issueKey ? (
        <div className="rt-issue-card">
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 8 }}>
            <span style={{ fontSize: 14, fontWeight: 600, color: 'var(--rt-ink)' }}>
              Connect {state.issueKey} to a release
            </span>
            <span className="rt-badge rt-badge-AT_RISK">Unlinked</span>
          </div>

          {state.releaseGateEvaluation &&
            (state.releaseGateEvaluation.status === 'BLOCKED' ||
              state.releaseGateEvaluation.status === 'INDETERMINATE') &&
            state.releaseGateEvaluation.reason && (
              <div className="rt-issue-status-block rt-issue-status-BLOCKED" role="alert">
                {state.releaseGateEvaluation.reason}
              </div>
            )}

          {state.suggestedLotCode && (
            <div style={{ fontSize: 12, color: 'var(--rt-info-ink)', fontWeight: 500 }}>
              Suggested match from summary: {state.suggestedLotCode}
            </div>
          )}

          <p style={{ margin: 0, fontSize: 12.5, color: 'var(--rt-ink-subtle)' }}>
            Link this issue to a tracked package so RecallTwin evaluates clearance checks automatically.
          </p>

          <select
            className="rt-select"
            aria-label="Select package release to link"
            value={linkLotId || lots[0].id}
            onChange={(e) => onChangeLinkLotId(e.target.value)}
          >
            {lots.map((l) => (
              <option key={l.id} value={l.id}>
                {formatPackageDisplayName(l, identityByLotId.get(l.id))} ({formatLotStatus(l.status)})
              </option>
            ))}
          </select>

          <button
            type="button"
            className="rt-btn rt-btn-primary"
            style={{ width: '100%' }}
            disabled={busy}
            onClick={() => void onLinkCurrentIssue()}
          >
            Link {state.issueKey}
          </button>
        </div>
      ) : (blast || state.releaseGateEvaluation || state.issueLinked) ? (
        <div className="rt-issue-card">
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', gap: 8 }}>
            <div style={{ minWidth: 0 }}>
              <div style={{ fontSize: 11, fontWeight: 600, color: 'var(--rt-ink-muted)', marginBottom: 2 }}>
                Release gate verdict
              </div>
              <div style={{ fontSize: 15, fontWeight: 600, color: 'var(--rt-ink)', overflowWrap: 'anywhere' }} title={currentLot?.lotCode}>
                {currentLotLabel}
              </div>
              <div style={{ fontSize: 12, color: 'var(--rt-ink-subtle)', marginTop: 2 }}>
                {registryLabel} · {sourceVer.label}
              </div>
            </div>
            <span className={`rt-badge ${statusLozenge.className}`}>{statusLozenge.label}</span>
          </div>

          <div className={`rt-issue-status-block ${toneClass}`} role={gateView.isErrorReason ? 'alert' : 'status'}>
            <div style={{ fontWeight: 500 }}>
              {gateView.reason ?? 'No manual holds or blocking conditions active.'}
            </div>
            {gateView.vulnerabilityCounts && (
              <div style={{ fontSize: 12 }}>
                {gateView.vulnerabilityCounts.affected} affecting release · {gateView.vulnerabilityCounts.unknown} need review
              </div>
            )}
            {gateView.warnings.length > 0 && (
              <div style={{ fontSize: 12, opacity: 0.92 }}>
                {gateView.warnings.join(' · ')}
              </div>
            )}
          </div>

          <div className="rt-meta-list" style={{ marginBottom: 0 }}>
            <div className="rt-meta-row" style={{ padding: '6px 0' }}>
              <span className="rt-meta-label" style={{ width: 108 }}>Affected service</span>
              <span className="rt-meta-value" style={{ fontSize: 12.5 }}>
                {blast && blast.affectedAssemblies.length > 0
                  ? blast.affectedAssemblies.map((a) => a.name).join(', ')
                  : 'No linked services'}
              </span>
            </div>
            {blast && (
              <div className="rt-meta-row" style={{ padding: '6px 0' }}>
                <span className="rt-meta-label" style={{ width: 108 }}>Deployments</span>
                <span className="rt-meta-value" style={{ fontSize: 12.5, fontWeight: 400 }}>
                  {blast.unitsAtRisk === 1 && currentLot?.unitCount === 1 && currentLot?.unitCostUsd === 1
                    ? '1 tracked deployment (default estimate)'
                    : `${blast.unitsAtRisk.toLocaleString()} ${blast.unitsAtRisk === 1 ? 'deployment' : 'deployments'}`}
                </span>
              </div>
            )}
            <div className="rt-meta-row" style={{ padding: '6px 0' }}>
              <span className="rt-meta-label" style={{ width: 108 }}>Gate policy</span>
              <span className="rt-meta-value" style={{ fontSize: 12.5, fontWeight: 400 }}>
                {policySummary}
              </span>
            </div>
          </div>

          {confirmHoldAction === issueHold.targetStatus ? (
            <div className="rt-confirm-box" role="region" aria-label="Confirm release status change">
              <span style={{ fontSize: 12.5 }}>
                Confirm {holdButtonLabel.toLowerCase()} for <strong>{currentLotLabel}</strong>?{' '}
                {issueHold.targetStatus === 'CLEARED'
                  ? 'Clears the manual hold while keeping recorded security items visible.'
                  : 'Marks this release On hold and blocks linked Jira checks.'}
              </span>
              <div className="rt-actions" style={{ width: '100%' }}>
                <button
                  type="button"
                  className={`rt-btn rt-btn-compact ${issueHold.tone === 'danger' ? 'rt-btn-danger' : 'rt-btn-success'}`}
                  style={{ flex: 1 }}
                  disabled={busy}
                  onClick={() => void onStatusChange(issueHold.targetStatus)}
                >
                  Confirm {holdButtonLabel}
                </button>
                <button
                  type="button"
                  className="rt-btn rt-btn-compact"
                  disabled={busy}
                  onClick={() => onSetConfirmHoldAction(null)}
                >
                  Cancel
                </button>
              </div>
            </div>
          ) : (
            <button
              type="button"
              className={`rt-btn ${issueHold.tone === 'danger' ? 'rt-btn-subtle-danger' : 'rt-btn-subtle-success'}`}
              style={{ width: '100%' }}
              disabled={busy}
              onClick={() => {
                if (needsReleaseConfirm || issueHold.targetStatus === 'QUARANTINED') {
                  onSetConfirmHoldAction(issueHold.targetStatus);
                } else {
                  void onStatusChange(issueHold.targetStatus);
                }
              }}
            >
              {holdButtonLabel}
            </button>
          )}

          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: 8 }}>
            {topSme && state.issueKey ? (
              <button
                type="button"
                className="rt-link-btn"
                style={{ fontSize: 12.5 }}
                disabled={busy}
                onClick={() => void onAssignLead(topSme.accountId, topSme.displayName, topSme.rationale, state.issueKey!)}
              >
                Assign lead ({topSme.displayName})
              </button>
            ) : (
              <span />
            )}
            <button
              type="button"
              className="rt-link-btn"
              style={{ fontSize: 12.5 }}
              aria-expanded={showMoreActions}
              onClick={() => setShowMoreActions((prev) => !prev)}
            >
              {showMoreActions ? 'Hide actions' : 'More actions'}
            </button>
          </div>

          {showMoreActions && (
            <div style={{ borderTop: '1px solid var(--rt-border)', paddingTop: 10, display: 'grid', gap: 8 }}>
              <div className="rt-actions" style={{ gap: 6 }}>
                <button
                  type="button"
                  className="rt-btn rt-btn-compact"
                  disabled={busy}
                  onClick={() => void onPublishSummary()}
                >
                  Publish summary
                </button>
                {state.issueKey && (
                  <button
                    type="button"
                    className="rt-btn rt-btn-compact"
                    onClick={() => setShowLinkSwitcher((prev) => !prev)}
                  >
                    {showLinkSwitcher ? 'Cancel switch' : 'Change release'}
                  </button>
                )}
              </div>

              {showLinkSwitcher && state.issueKey && (
                <div style={{ display: 'grid', gap: 6 }}>
                  <select
                    className="rt-select"
                    aria-label="Select another package release to link"
                    value={linkLotId || lots[0].id}
                    onChange={(e) => onChangeLinkLotId(e.target.value)}
                  >
                    {lots.map((l) => (
                      <option key={l.id} value={l.id}>
                        {formatPackageDisplayName(l, identityByLotId.get(l.id))} ({formatLotStatus(l.status)})
                      </option>
                    ))}
                  </select>
                  <button
                    type="button"
                    className="rt-btn rt-btn-compact rt-btn-primary"
                    disabled={busy}
                    onClick={() => void onLinkCurrentIssue()}
                  >
                    Link to {state.issueKey}
                  </button>
                </div>
              )}

              {currentLot && (
                <TechnicalDetailsDisclosure
                  lotCode={currentLot.lotCode}
                  identity={currentIdentity}
                  sbomRefs={(state.sbomComponents ?? []).filter((c) => c.lotId === currentLot.id)}
                  sbomsById={sbomsById}
                  observedLinkCount={(state.edgeEvidence ?? []).filter((ev) => ev.sourceId === currentLot.id || ev.targetId === currentLot.id).length}
                />
              )}
            </div>
          )}

          <p style={{ fontSize: 11, color: 'var(--rt-ink-muted)', margin: 0 }}>
            {ISSUE_PANEL_GATE_SCOPE_NOTE}
          </p>
        </div>
      ) : null}
    </div>
  );
};
