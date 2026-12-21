import React, { useMemo, useState } from 'react';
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
import {
  buildIssueGateNarrative,
  classifyIssuePanelError,
  resolveIssueGatePresentation,
  resolveLinkedLotsForIssue,
} from '../utils/issueGateDisplay';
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
  onSelectLinkedLot?: (lotId: string) => Promise<void>;
  confirmHoldAction: 'QUARANTINED' | 'CLEARED' | null;
  onSetConfirmHoldAction: (target: 'QUARANTINED' | 'CLEARED' | null) => void;
  onStatusChange: (status: 'QUARANTINED' | 'CLEARED', lotId?: string) => Promise<void>;
  onAssignLead: (accountId: string, displayName: string, rationale: string, issueKey: string) => Promise<void>;
  onPublishSummary: () => Promise<void>;
  onSeedDemo: (confirmReset: boolean) => Promise<void>;
  onOpenCommandCenter?: (options?: { tab?: 'GRAPH' | 'VULNS'; lotId?: string }) => Promise<void>;
  onOpenSafeUrl: (url?: string) => Promise<void>;
  busy: boolean;
  errorMsg: string | null;
  notice: { text: string; linkUrl?: string; linkLabel?: string } | null;
}

function lotStatusLozenge(status?: ComponentLot['status']): { className: string; label: string } {
  if (status === 'QUARANTINED') return { className: 'rt-badge-QUARANTINED', label: 'On hold' };
  if (status === 'AT_RISK') return { className: 'rt-badge-AT_RISK', label: 'Needs review' };
  return { className: 'rt-badge-CLEARED', label: 'Ready' };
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
  onSelectLinkedLot,
  confirmHoldAction,
  onSetConfirmHoldAction,
  onStatusChange,
  onAssignLead,
  onPublishSummary,
  onSeedDemo,
  onOpenCommandCenter,
  onOpenSafeUrl,
  busy,
  errorMsg,
  notice,
}) => {
  const [showMoreActions, setShowMoreActions] = useState<boolean>(false);
  const [showLinkSwitcher, setShowLinkSwitcher] = useState<boolean>(false);
  const [confirmDemoLoad, setConfirmDemoLoad] = useState<boolean>(false);

  const lots = state.dataset.lots;
  const hasWorkspaceData =
    lots.length > 0 || state.dataset.suppliers.length > 0 || state.dataset.assemblies.length > 0;
  const linkedLots = useMemo(
    () =>
      resolveLinkedLotsForIssue({
        issueKey: state.issueKey,
        linkedLotId: state.linkedLotId,
        dataset: state.dataset,
      }),
    [state.issueKey, state.linkedLotId, state.dataset],
  );
  const inspectedLot =
    (currentLot && linkedLots.some((l) => l.id === currentLot.id) ? currentLot : linkedLots[0]) ?? currentLot;
  const inspectedIdentity = inspectedLot
    ? identityByLotId.get(inspectedLot.id) ?? currentIdentity
    : currentIdentity;
  const supplierById = useMemo(
    () => new Map(state.dataset.suppliers.map((s) => [s.id, s])),
    [state.dataset.suppliers],
  );
  const inspectedSupplier = inspectedLot
    ? supplierById.get(inspectedLot.supplierId) ?? currentSupplier
    : currentSupplier;

  const gateView = resolveIssueGatePresentation(state.releaseGateEvaluation);
  const topSme = state.twg.rankedSmes[0];

  const currentLotLabel = inspectedLot
    ? formatPackageDisplayName(inspectedLot, inspectedIdentity)
    : 'Linked package release';
  const sourceVer = formatSourceVerification(inspectedIdentity);
  const registryLabel = formatPackageRegistryLabel(inspectedIdentity, inspectedSupplier);
  const issueHold = getContextualHoldAction(inspectedLot?.status);

  const packageFindingsCount = useMemo(() => {
    if (!inspectedLot) return 0;
    return (state.packageFindings ?? []).filter(
      (f) => f.lotId === inspectedLot.id && (f.applicabilityStatus === 'AFFECTED' || f.applicabilityStatus === 'UNKNOWN'),
    ).length;
  }, [state.packageFindings, inspectedLot]);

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

  const narrative = buildIssueGateNarrative({
    issueKey: state.issueKey,
    gateView,
    inspectedLot,
    linkedCount: linkedLots.length,
    linkedReleaseLabel: currentLotLabel,
  });

  const pkgStatusBadge = lotStatusLozenge(inspectedLot?.status);
  const holdButtonLabel = issueHold.targetStatus === 'CLEARED' ? 'Remove hold' : 'Put on hold';
  const classifiedError = errorMsg ? classifyIssuePanelError(errorMsg) : null;

  return (
    <div className="rt-issue-shell" aria-busy={busy}>
      {busy && (
        <div className="rt-banner" role="status" style={{ marginBottom: 0 }}>
          Updating release gate details...
        </div>
      )}

      {classifiedError && (
        <div className="rt-banner rt-banner-error" role="alert" style={{ marginBottom: 0, display: 'grid', gap: 4 }}>
          <strong>{classifiedError.title}</strong>
          <span>{classifiedError.summary}</span>
          <span style={{ fontSize: 12, color: 'var(--rt-ink-subtle)' }}>{classifiedError.guidance}</span>
        </div>
      )}

      {notice && (
        <div
          className="rt-banner"
          role="status"
          style={{ marginBottom: 0, display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 8 }}
        >
          <span>{notice.text}</span>
          {notice.linkUrl && (
            <button type="button" className="rt-link-btn" onClick={() => void onOpenSafeUrl(notice.linkUrl)}>
              {notice.linkLabel ?? 'Open'}
            </button>
          )}
        </div>
      )}

      {lots.length === 0 ? (
        <div className="rt-issue-card">
          <div>
            <div style={{ fontSize: 14, fontWeight: 600, color: 'var(--rt-ink)' }}>
              {hasWorkspaceData
                ? 'Partial project records without releases'
                : `No releases tracked in ${state.projectKey ?? 'this project'} yet`}
            </div>
            <p style={{ margin: '4px 0 0', fontSize: 12.5, color: 'var(--rt-ink-subtle)' }}>
              Import a CycloneDX SBOM or register a package release in RecallTwin Command Center to track release checks on {state.issueKey ?? 'this Jira issue'}.
            </p>
          </div>

          {onOpenCommandCenter && (
            <button
              type="button"
              className="rt-btn rt-btn-primary"
              style={{ width: '100%' }}
              disabled={busy}
              onClick={() => void onOpenCommandCenter({ tab: 'GRAPH' })}
            >
              Open RecallTwin Command Center
            </button>
          )}

          <div className="rt-demo-section">
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
              <span style={{ fontSize: 12.5, fontWeight: 600, color: 'var(--rt-ink)' }}>Optional example dataset</span>
              <span className="rt-badge rt-badge-NEUTRAL">Example data only</span>
            </div>
            <p style={{ margin: '4px 0 8px', fontSize: 12, color: 'var(--rt-ink-muted)' }}>
              For sandbox testing only, not real customer inventory. Adds 4 sample packages, demo services, and sample dependency links in {state.projectKey ?? 'this project'}.
              {hasWorkspaceData ? ' Resetting removes existing partial records while keeping audit history.' : ''}
            </p>

            {confirmDemoLoad ? (
              <div className="rt-confirm-box" role="region" aria-label="Confirm loading example dataset">
                <span style={{ fontSize: 12 }}>
                  {hasWorkspaceData
                    ? `Overwrite partial project records in ${state.projectKey ?? 'this project'} and load 4 example packages?`
                    : `Load 4 example packages and sample services into ${state.projectKey ?? 'this project'}?`}
                </span>
                <div className="rt-actions" style={{ width: '100%' }}>
                  <button
                    type="button"
                    className={`rt-btn rt-btn-compact ${hasWorkspaceData ? 'rt-btn-danger' : 'rt-btn-primary'}`}
                    style={{ flex: 1 }}
                    disabled={busy}
                    onClick={() => {
                      setConfirmDemoLoad(false);
                      void onSeedDemo(hasWorkspaceData);
                    }}
                  >
                    {hasWorkspaceData ? 'Confirm Demo Reset' : 'Confirm & load example data'}
                  </button>
                  <button
                    type="button"
                    className="rt-btn rt-btn-compact"
                    disabled={busy}
                    onClick={() => setConfirmDemoLoad(false)}
                  >
                    Cancel
                  </button>
                </div>
              </div>
            ) : (
              <button
                type="button"
                className="rt-btn rt-btn-compact"
                disabled={busy}
                onClick={() => setConfirmDemoLoad(true)}
              >
                {hasWorkspaceData ? 'Reset & Load Demo Dataset' : 'Load Demo Dataset (4 sample packages)'}
              </button>
            )}
          </div>
        </div>
      ) : !state.issueLinked && state.issueKey ? (
        <div className="rt-issue-card">
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 8 }}>
            <span style={{ fontSize: 14, fontWeight: 600, color: 'var(--rt-ink)' }}>
              Link {state.issueKey} to a release
            </span>
            <span className="rt-badge rt-badge-NEUTRAL">No linked release</span>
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
              Suggested match from issue summary: {state.suggestedLotCode}
            </div>
          )}

          <p style={{ margin: 0, fontSize: 12.5, color: 'var(--rt-ink-subtle)' }}>
            No package release is connected to {state.issueKey} yet. Choose a release below so this panel can show holds, affected services, and findings. Viewing this panel never changes release status.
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

          <div style={{ display: 'grid', gap: 8 }}>
            <button
              type="button"
              className="rt-btn rt-btn-primary"
              style={{ width: '100%' }}
              disabled={busy}
              onClick={() => void onLinkCurrentIssue()}
            >
              Link {state.issueKey}
            </button>
            {onOpenCommandCenter && (
              <button
                type="button"
                className="rt-btn rt-btn-compact"
                style={{ width: '100%' }}
                disabled={busy}
                onClick={() => void onOpenCommandCenter({ tab: 'GRAPH' })}
              >
                Open RecallTwin Command Center
              </button>
            )}
          </div>
        </div>
      ) : (blast || state.releaseGateEvaluation || state.issueLinked) ? (
        <div className="rt-issue-card">
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', gap: 8 }}>
            <div style={{ minWidth: 0 }}>
              <div style={{ fontSize: 11, fontWeight: 600, color: 'var(--rt-ink-muted)', marginBottom: 2 }}>
                {state.issueKey ? `${state.issueKey} release gate` : 'Release gate verdict'}
              </div>
              <div style={{ fontSize: 15, fontWeight: 600, color: 'var(--rt-ink)', overflowWrap: 'anywhere' }} title={inspectedLot?.lotCode}>
                {currentLotLabel}
              </div>
              <div style={{ fontSize: 12, color: 'var(--rt-ink-subtle)', marginTop: 2, display: 'flex', alignItems: 'center', gap: 6, flexWrap: 'wrap' }}>
                <span>{registryLabel} · {sourceVer.label}</span>
                <span className={`rt-badge ${pkgStatusBadge.className}`}>{pkgStatusBadge.label}</span>
              </div>
            </div>
            <span className={`rt-badge ${gateView.badgeClass}`}>{gateView.badgeLabel}</span>
          </div>

          {linkedLots.length > 1 && (
            <div className="rt-issue-multi-switcher" role="group" aria-label={`Linked releases (${linkedLots.length})`}>
              <div style={{ fontSize: 11.5, fontWeight: 600, color: 'var(--rt-ink-muted)' }}>
                {linkedLots.length} linked releases evaluated by this gate
              </div>
              <div style={{ display: 'flex', flexWrap: 'wrap', gap: 6 }}>
                {linkedLots.map((lot) => {
                  const selected = inspectedLot?.id === lot.id;
                  const lotLabel = formatPackageDisplayName(lot, identityByLotId.get(lot.id));
                  return (
                    <button
                      key={lot.id}
                      type="button"
                      aria-pressed={selected}
                      className={`rt-pill-btn ${selected ? 'rt-pill-btn-active' : ''}`}
                      disabled={busy}
                      onClick={() => void onSelectLinkedLot?.(lot.id)}
                    >
                      {lotLabel}
                    </button>
                  );
                })}
              </div>
            </div>
          )}

          <div className={`rt-issue-status-block ${toneClass}`} role={gateView.isErrorReason ? 'alert' : 'status'}>
            <div style={{ fontWeight: 600 }}>{narrative.headline}</div>
            <div>
              <strong>Why:</strong> {narrative.whyText}
            </div>
            <div>
              <strong>Next step:</strong> {narrative.nextStepText}
            </div>
            {gateView.vulnerabilityCounts && (
              <div style={{ fontSize: 12 }}>
                {gateView.vulnerabilityCounts.affected} affecting release · {gateView.vulnerabilityCounts.unknown} need review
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
                  {blast.unitsAtRisk === 1 && inspectedLot?.unitCount === 1 && inspectedLot?.unitCostUsd === 1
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

          {onOpenCommandCenter && inspectedLot && (
            <div className="rt-actions" style={{ gap: 8 }}>
              <button
                type="button"
                className="rt-btn rt-btn-compact"
                style={{ flex: 1 }}
                disabled={busy}
                onClick={() => void onOpenCommandCenter({ tab: 'GRAPH', lotId: inspectedLot.id })}
              >
                Open release details
              </button>
              {(packageFindingsCount > 0 || (gateView.vulnerabilityCounts?.affected ?? 0) + (gateView.vulnerabilityCounts?.unknown ?? 0) > 0) && (
                <button
                  type="button"
                  className="rt-btn rt-btn-compact"
                  style={{ flex: 1 }}
                  disabled={busy}
                  onClick={() => void onOpenCommandCenter({ tab: 'VULNS', lotId: inspectedLot.id })}
                >
                  Review security findings ({packageFindingsCount || (gateView.vulnerabilityCounts?.affected ?? 0) + (gateView.vulnerabilityCounts?.unknown ?? 0)})
                </button>
              )}
            </div>
          )}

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
                  onClick={() => void onStatusChange(issueHold.targetStatus, inspectedLot?.id)}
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
                  void onStatusChange(issueHold.targetStatus, inspectedLot?.id);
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
                    {showLinkSwitcher ? 'Cancel link' : 'Link another release'}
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

              {inspectedLot && (
                <TechnicalDetailsDisclosure
                  lotCode={inspectedLot.lotCode}
                  identity={inspectedIdentity}
                  sbomRefs={(state.sbomComponents ?? []).filter((c) => c.lotId === inspectedLot.id)}
                  sbomsById={sbomsById}
                  observedLinkCount={(state.edgeEvidence ?? []).filter((ev) => ev.sourceId === inspectedLot.id || ev.targetId === inspectedLot.id).length}
                />
              )}
            </div>
          )}

          <div style={{ fontSize: 11, color: 'var(--rt-ink-muted)', display: 'grid', gap: 3 }}>
            <span>Viewing this panel is read-only and does not approve or change release status.</span>
            <span>{ISSUE_PANEL_GATE_SCOPE_NOTE}</span>
          </div>
        </div>
      ) : null}
    </div>
  );
};
