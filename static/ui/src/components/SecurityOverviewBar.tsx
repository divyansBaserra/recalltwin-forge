import React, { useMemo } from 'react';
import {
  AdvisoryRecord,
  ComponentLot,
  PackageFindingRecord,
  PackageIdentityRecord,
  VulnerabilitySeverity,
} from '../types';
import {
  describeApplicabilityPlain,
  formatPackageDisplayName,
  formatVulnerabilitySeverity,
} from '../utils/editorialFormat';
import {
  computeSeverityBreakdown,
  SeverityFilter,
} from '../utils/vulnFindingsView';

interface Props {
  findings: PackageFindingRecord[];
  advisories: AdvisoryRecord[];
  lots: ComponentLot[];
  packageIdentities: PackageIdentityRecord[];
  selectedSeverity: SeverityFilter;
  onSelectSeverity: (severity: SeverityFilter) => void;
  onInspectFinding?: (finding: PackageFindingRecord, lotCode?: string) => void;
  onOpenSecurityWorkspace?: () => void;
  onOpenSbomImport?: () => void;
  vulnerabilityPolicyCorrupt?: boolean;
  showPreviewList?: boolean;
}

const SEV_COLOR: Record<VulnerabilitySeverity, string> = {
  CRITICAL: '#ae2e24',
  HIGH: '#d95817',
  MEDIUM: '#cf9f02',
  LOW: '#0c66e4',
  INFO: '#5e6c84',
  NONE: '#8590a2',
  UNKNOWN: '#6e7787',
};

const SEV_DOT_CLASS: Record<VulnerabilitySeverity, string> = {
  CRITICAL: 'rt-sev-dot-critical',
  HIGH: 'rt-sev-dot-high',
  MEDIUM: 'rt-sev-dot-medium',
  LOW: 'rt-sev-dot-low',
  INFO: 'rt-sev-dot-neutral',
  NONE: 'rt-sev-dot-neutral',
  UNKNOWN: 'rt-sev-dot-neutral',
};

export const SecurityOverviewBar: React.FC<Props> = ({
  findings,
  advisories,
  lots,
  packageIdentities,
  selectedSeverity,
  onSelectSeverity,
  onInspectFinding,
  onOpenSecurityWorkspace,
  onOpenSbomImport,
  vulnerabilityPolicyCorrupt = false,
  showPreviewList = true,
}) => {
  const advisoryById = useMemo(() => new Map(advisories.map((a) => [a.id, a])), [advisories]);
  const lotById = useMemo(() => new Map(lots.map((l) => [l.id, l])), [lots]);
  const identityByLotId = useMemo(() => new Map(packageIdentities.map((p) => [p.lotId, p])), [packageIdentities]);

  const breakdown = useMemo(
    () => computeSeverityBreakdown(findings, advisoryById),
    [findings, advisoryById],
  );

  const nonEmptySegments = breakdown.buckets.filter((b) => b.count > 0);

  const previewFindings = useMemo(() => {
    if (!showPreviewList || findings.length === 0) return [];
    const matching = findings.filter((f) => {
      if (selectedSeverity === 'ALL') return f.applicabilityStatus === 'AFFECTED' || f.applicabilityStatus === 'UNKNOWN';
      const rawSev = advisoryById.get(f.advisoryId)?.primarySeverity ?? 'UNKNOWN';
      const sev: VulnerabilitySeverity =
        rawSev === 'CRITICAL' || rawSev === 'HIGH' || rawSev === 'MEDIUM' || rawSev === 'LOW' ? rawSev : 'UNKNOWN';
      return sev === selectedSeverity;
    });
    const list = matching.length > 0 || selectedSeverity !== 'ALL' ? matching : findings;
    return list.slice(0, 3);
  }, [showPreviewList, findings, selectedSeverity, advisoryById]);

  return (
    <section className="rt-ops-panel" aria-label="Security Overview">
      <div className="rt-ops-panel-head">
        <div>
          <h2 className="rt-ops-heading">Security Overview</h2>
          <p className="rt-ops-sub">
            {breakdown.total === 0
              ? 'No security advisories imported yet'
              : `${breakdown.openCount} open (${breakdown.affectedCount} affecting · ${breakdown.unknownCount} unconfirmed) of ${breakdown.total} total`}
          </p>
        </div>
        <div className="rt-actions" style={{ gap: 6 }}>
          {vulnerabilityPolicyCorrupt && (
            <span className="rt-badge rt-badge-QUARANTINED" title="Stored policy is invalid; Jira gates fail closed.">
              Policy fail closed
            </span>
          )}
          {selectedSeverity !== 'ALL' && (
            <button
              type="button"
              className="rt-link-btn"
              style={{ fontSize: 12 }}
              onClick={() => onSelectSeverity('ALL')}
            >
              Clear severity
            </button>
          )}
          {onOpenSecurityWorkspace && (
            <button
              type="button"
              className="rt-link-btn"
              style={{ fontSize: 12 }}
              onClick={onOpenSecurityWorkspace}
            >
              All findings
            </button>
          )}
        </div>
      </div>

      {breakdown.total === 0 ? (
        <div className="rt-ops-empty">
          <span>Import a CycloneDX 1.4–1.6 SBOM with advisories to populate severity posture.</span>
          {onOpenSbomImport && (
            <button
              type="button"
              className="rt-btn rt-btn-compact"
              onClick={onOpenSbomImport}
            >
              Import SBOM
            </button>
          )}
        </div>
      ) : (
        <>
          <div className="rt-sev-track" role="group" aria-label="Severity distribution">
            {nonEmptySegments.map((bucket) => {
              const active = selectedSeverity === bucket.severity;
              const dimmed = selectedSeverity !== 'ALL' && !active;
              return (
                <button
                  key={bucket.severity}
                  type="button"
                  className={`rt-sev-segment ${active ? 'rt-sev-segment-active' : ''} ${dimmed ? 'rt-sev-segment-dim' : ''}`}
                  style={{
                    flexGrow: bucket.count,
                    background: SEV_COLOR[bucket.severity],
                  }}
                  aria-pressed={active}
                  aria-label={`Filter ${bucket.label} findings (${bucket.count} total, ${bucket.openCount} open)`}
                  title={`${bucket.label}: ${bucket.count} total (${bucket.affectedCount} affecting, ${bucket.unknownCount} unconfirmed)`}
                  onClick={() => onSelectSeverity(active ? 'ALL' : bucket.severity)}
                />
              );
            })}
          </div>

          <div className="rt-sev-chips" role="group" aria-label="Filter findings by severity">
            {breakdown.buckets.map((bucket) => {
              const active = selectedSeverity === bucket.severity;
              return (
                <button
                  key={bucket.severity}
                  type="button"
                  aria-pressed={active}
                  disabled={bucket.count === 0}
                  className={`rt-sev-chip ${active ? 'rt-sev-chip-active' : ''}`}
                  title={
                    bucket.count === 0
                      ? `0 ${bucket.label.toLowerCase()} advisories recorded`
                      : `${bucket.label}: ${bucket.affectedCount} affecting, ${bucket.unknownCount} unconfirmed, ${bucket.fixedCount} fixed`
                  }
                  onClick={() => onSelectSeverity(active ? 'ALL' : bucket.severity)}
                >
                  <span className={`rt-sev-dot ${SEV_DOT_CLASS[bucket.severity]}`} aria-hidden="true" />
                  <span className="rt-sev-name">{bucket.label}</span>
                  <span className="rt-sev-count">{bucket.count}</span>
                </button>
              );
            })}
          </div>

          {showPreviewList && (
            <div className="rt-sev-preview">
              {previewFindings.length === 0 ? (
                <div className="rt-sev-preview-empty">
                  <span>
                    No {selectedSeverity === 'ALL' ? 'open' : formatVulnerabilitySeverity(selectedSeverity).toLowerCase()} advisories in this project.
                  </span>
                </div>
              ) : (
                previewFindings.map((finding) => {
                  const adv = advisoryById.get(finding.advisoryId);
                  const lot = lotById.get(finding.lotId);
                  const pkgName = lot
                    ? formatPackageDisplayName(lot, identityByLotId.get(lot.id))
                    : finding.lotId;
                  const sev = adv?.primarySeverity ?? 'UNKNOWN';
                  const provenanceText =
                    finding.fixedVersion && finding.fixProvenance === 'VERIFIED_ADVISORY_FIELD'
                      ? `Verified fix: ${finding.fixedVersion}`
                      : finding.recommendedUpgrade
                        ? `Team note: ${finding.recommendedUpgrade}`
                        : 'No verified fix';

                  return (
                    <button
                      key={finding.id}
                      type="button"
                      className="rt-sev-finding-row"
                      onClick={() => onInspectFinding?.(finding, lot?.lotCode)}
                    >
                      <span className="rt-sev-finding-main">
                        <span className="rt-mono-chip">{adv?.primaryId ?? finding.advisoryId}</span>
                        <span className="rt-sev-finding-pkg">{pkgName}</span>
                      </span>
                      <span className="rt-sev-finding-meta">
                        <span>{formatVulnerabilitySeverity(sev)}</span>
                        <span>·</span>
                        <span>{describeApplicabilityPlain(finding.applicabilityStatus)}</span>
                        <span>·</span>
                        <span>{provenanceText}</span>
                      </span>
                    </button>
                  );
                })
              )}
            </div>
          )}
        </>
      )}
    </section>
  );
};
