import React, { useEffect, useMemo, useRef, useState } from 'react';
import { events, invoke, NavigationTarget, router, rovo, showFlag, view } from '@forge/bridge';
import { computeBlastRadius, simulateMitigation } from '../../../src/domain/blastRadius';
import { computePrecisionRecallTelemetry } from '../../../src/domain/reliabilityEngine';
import { CommandPaletteModal } from './components/CommandPaletteModal';
import { JiraIssuePanel } from './components/JiraIssuePanel';
import { CreateLotFormPayload, LotManagerModal } from './components/LotManagerModal';
import { McpConsolePanel } from './components/McpConsolePanel';
import { ReleasesWorkspace } from './components/ReleasesWorkspace';
import { SbomImportModal } from './components/SbomImportModal';
import { VulnerabilityPolicyPanel } from './components/VulnerabilityPolicyPanel';
import {
  DashboardState,
  PackageFindingRecord,
  SimulationDelta,
  VulnerabilityGatePolicy,
} from './types';
import {
  formatImpactTier,
  formatLotStatus,
  formatPackageDisplayName,
} from './utils/editorialFormat';
import {
  MAX_BULK_HOLD_SELECTION,
  parsePartialBulkHoldError,
  summarizeBulkHoldOutcome,
} from './utils/issueGateDisplay';
import {
  buildCommandPaletteItems,
  CommandPaletteItem,
  formatSyncChipLabel,
  getScopedLinkedJiraIssues,
  normalizeTabParam,
  PRIMARY_WORKSPACES,
  ReleaseHealthFilter,
  resolveReleaseSubView,
  resolveWorkspaceForTab,
  TabKey,
  WorkspaceKey,
} from './utils/navigationModel';
import { ManualTriageInput, SeverityFilter } from './utils/vulnFindingsView';

function isSafeAtlassianPath(url: string | undefined): url is string {
  return Boolean(
    url &&
      (url.startsWith('/wiki/') ||
        url.startsWith('/browse/') ||
        url.startsWith('/jira') ||
        url.startsWith('content:')),
  );
}

export const App: React.FC = () => {
  const [moduleKey, setModuleKey] = useState<string>('recalltwin-command-center');
  const [state, setState] = useState<DashboardState | null>(null);
  const [selectedLotId, setSelectedLotId] = useState<string>('');
  const [selectedNodeId, setSelectedNodeId] = useState<string>('');
  const [maxHops, setMaxHops] = useState<number>(4);
  const [showCreateModal, setShowCreateModal] = useState<boolean>(false);
  const [createModalError, setCreateModalError] = useState<string | null>(null);
  const [showSbomModal, setShowSbomModal] = useState<boolean>(false);
  const [sbomModalError, setSbomModalError] = useState<string | null>(null);
  const sbomInFlightRef = useRef<boolean>(false);
  const [linkLotId, setLinkLotId] = useState<string>('');
  const [delayDays, setDelayDays] = useState<number>(7);
  const [scopePct, setScopePct] = useState<number>(100);
  const [simulation, setSimulation] = useState<SimulationDelta | null>(null);
  const [activeTab, setActiveTab] = useState<TabKey>('GRAPH');
  const [releaseHealthFilter, setReleaseHealthFilter] = useState<ReleaseHealthFilter>('ALL');
  const [findingSeverityFilter, setFindingSeverityFilter] = useState<SeverityFilter>('ALL');
  const [findingsFilterText, setFindingsFilterText] = useState<string | undefined>(undefined);
  const [focusedFindingId, setFocusedFindingId] = useState<string | null>(null);
  const [auditFilterText, setAuditFilterText] = useState<string | undefined>(undefined);
  const [commandPaletteOpen, setCommandPaletteOpen] = useState<boolean>(false);
  const [externalGraphTrigger, setExternalGraphTrigger] = useState<number>(0);
  const [externalSimulatorTrigger, setExternalSimulatorTrigger] = useState<number>(0);
  const [confirmHoldAction, setConfirmHoldAction] = useState<'QUARANTINED' | 'CLEARED' | null>(null);
  const [busy, setBusy] = useState<boolean>(false);
  const [notice, setNotice] = useState<{ text: string; linkUrl?: string; linkLabel?: string } | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [lastSyncedAt, setLastSyncedAt] = useState<string>('');
  const [rovoAvailable, setRovoAvailable] = useState<boolean>(false);
  const refreshSeqRef = useRef<number>(0);
  const lastRefreshMsRef = useRef<number>(0);
  const selectedLotIdRef = useRef<string>('');
  const userSelectedTabRef = useRef<boolean>(false);
  const historyRef = useRef<{ replace: (to: string | { search?: string }) => void } | null>(null);
  const searchInputRef = useRef<HTMLInputElement | null>(null);

  selectedLotIdRef.current = selectedLotId;

  function selectTab(nextTab: TabKey, clearFindingsFilter = false) {
    userSelectedTabRef.current = true;
    if (clearFindingsFilter) {
      setFindingsFilterText(undefined);
    }
    setConfirmHoldAction(null);
    setActiveTab(nextTab);
  }

  function selectWorkspace(workspace: WorkspaceKey) {
    if (workspace === 'SECURITY') {
      selectTab('VULNS', activeTab !== 'VULNS');
      return;
    }
    if (workspace === 'ACTIVITY') {
      setAuditFilterText('');
      selectTab('AUDIT');
      return;
    }
    selectTab('GRAPH');
  }

  function emitLiveUpdate(action: string, title: string, type: 'info' | 'success' | 'warning' | 'error' = 'info') {
    try {
      showFlag({ id: `rt-${Date.now()}`, title, type, isAutoDismiss: true });
    } catch {
      // Ignore outside Forge host
    }
    try {
      void events.emit('recalltwin:state-updated', { action, at: Date.now() });
    } catch {
      // Ignore outside Forge host
    }
    try {
      if (typeof BroadcastChannel !== 'undefined') {
        const ch = new BroadcastChannel('recalltwin-live-sync');
        ch.postMessage({ action, at: Date.now() });
        ch.close();
      }
    } catch {
      // Ignore unsupported environments
    }
  }

  async function refreshDashboard(lotId?: string, hopsOverride?: number) {
    const seq = ++refreshSeqRef.current;
    setBusy(true);
    setErrorMsg(null);
    try {
      const ctx = (await view.getContext()) as { moduleKey?: string };
      if (seq !== refreshSeqRef.current) return;
      if (ctx?.moduleKey) setModuleKey(ctx.moduleKey);
      const data = (await invoke('getDashboardState', {
        selectedRootId: lotId,
        maxHops: hopsOverride ?? maxHops,
      })) as DashboardState;
      if (seq !== refreshSeqRef.current) return;
      setState(data);

      const lots = data.dataset.lots;
      const rootInLots =
        data.blast?.rootId && lots.some((l) => l.id === data.blast?.rootId)
          ? data.blast.rootId
          : undefined;
      const resolvedLotId =
        lotId && lots.some((l) => l.id === lotId)
          ? lotId
          : (data.linkedLotId && lots.some((l) => l.id === data.linkedLotId)
              ? data.linkedLotId
              : undefined) ??
            rootInLots ??
            (data.suggestedLotId && lots.some((l) => l.id === data.suggestedLotId)
              ? data.suggestedLotId
              : undefined) ??
            lots[0]?.id;

      if (resolvedLotId) {
        setSelectedLotId(resolvedLotId);
      }
      const nextNode = data.blast?.rootId ?? resolvedLotId;
      if (nextNode) {
        setSelectedNodeId(nextNode);
      }

      if (!linkLotId || !lots.some((l) => l.id === linkLotId)) {
        const preferredLotId = data.suggestedLotId ?? lots[0]?.id ?? '';
        setLinkLotId(preferredLotId);
      }
    } catch (err) {
      if (seq === refreshSeqRef.current) {
        setErrorMsg(err instanceof Error ? err.message : 'Failed to load RecallTwin data.');
      }
    } finally {
      if (seq === refreshSeqRef.current) {
        lastRefreshMsRef.current = Date.now();
        setLastSyncedAt(new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' }));
        setBusy(false);
      }
    }
  }

  useEffect(() => {
    void view.theme?.enable().catch(() => {});
    let initialLot: string | undefined;
    let initialHops: number | undefined;
    void (async () => {
      try {
        const history = await view.createHistory();
        historyRef.current = history;
        const qs = new URLSearchParams(history.location.search || window.location.search);
        const rawTab = qs.get('tab');
        if (rawTab && !userSelectedTabRef.current) {
          setActiveTab(normalizeTabParam(rawTab));
        }
        const lotParam = qs.get('lot')?.trim();
        if (lotParam) {
          initialLot = lotParam;
          setSelectedLotId(lotParam);
        }
        const hopsParam = Number(qs.get('hops'));
        if (Number.isFinite(hopsParam) && hopsParam >= 1 && hopsParam <= 6) {
          initialHops = Math.floor(hopsParam);
          setMaxHops(initialHops);
        }
      } catch {
        // Fallback outside Forge history runtime
      } finally {
        void refreshDashboard(initialLot, initialHops);
      }
    })();

    void rovo
      .isEnabled()
      .then((enabled) => setRovoAvailable(Boolean(enabled)))
      .catch(() => setRovoAvailable(false));

    let unsubJira: (() => void) | undefined;
    let unsubLocal: (() => void) | undefined;

    void events
      .on('JIRA_ISSUE_CHANGED', () => {
        void refreshDashboard(selectedLotIdRef.current);
      })
      .then((sub) => {
        unsubJira = sub?.unsubscribe;
      })
      .catch(() => {});

    void events
      .on('recalltwin:state-updated', () => {
        void refreshDashboard(selectedLotIdRef.current);
      })
      .then((sub) => {
        unsubLocal = sub?.unsubscribe;
      })
      .catch(() => {});

    let bc: BroadcastChannel | null = null;
    try {
      if (typeof BroadcastChannel !== 'undefined') {
        bc = new BroadcastChannel('recalltwin-live-sync');
        bc.onmessage = () => {
          void refreshDashboard(selectedLotIdRef.current);
        };
      }
    } catch {
      bc = null;
    }

    const onVisibility = () => {
      if (document.visibilityState === 'visible' && Date.now() - lastRefreshMsRef.current > 12_000) {
        void refreshDashboard(selectedLotIdRef.current);
      }
    };
    const onKeyDown = (event: KeyboardEvent) => {
      if ((event.metaKey || event.ctrlKey) && event.key.toLowerCase() === 'k') {
        event.preventDefault();
        setCommandPaletteOpen((prev) => !prev);
      }
    };
    document.addEventListener('visibilitychange', onVisibility);
    document.addEventListener('keydown', onKeyDown);

    return () => {
      document.removeEventListener('visibilitychange', onVisibility);
      document.removeEventListener('keydown', onKeyDown);
      if (bc) bc.close();
      if (unsubJira) void unsubJira();
      if (unsubLocal) void unsubLocal();
    };
  }, []);

  useEffect(() => {
    if (!state || moduleKey === 'recalltwin-issue-panel') return;
    try {
      const qs = new URLSearchParams();
      qs.set('tab', activeTab);
      if (selectedLotId) qs.set('lot', selectedLotId);
      qs.set('hops', String(maxHops));
      const searchStr = `?${qs.toString()}`;
      if (historyRef.current) {
        historyRef.current.replace({ search: searchStr });
      }
    } catch {
      // Ignore outside Forge host
    }
  }, [activeTab, selectedLotId, maxHops, moduleKey, Boolean(state)]);

  async function openSafeUrl(url?: string) {
    if (!isSafeAtlassianPath(url)) {
      return;
    }
    try {
      if (url.startsWith('/browse/')) {
        const key = url.slice('/browse/'.length).trim();
        if (/^[A-Z][A-Z0-9_]{1,15}-\d{1,8}$/.test(key)) {
          await router.open({ target: NavigationTarget.Issue, issueKey: key });
          return;
        }
      }
      if (url.startsWith('content:')) {
        const contentId = url.slice('content:'.length).trim();
        if (/^[A-Za-z0-9_-]{1,32}$/.test(contentId)) {
          await router.open({ target: NavigationTarget.ContentView, contentId });
          return;
        }
      }
      await router.open(url);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Unable to navigate to Atlassian target.');
    }
  }

  async function handleSeedDemo(confirmedReset: boolean = false) {
    setBusy(true);
    setErrorMsg(null);
    try {
      const payload = confirmedReset
        ? { confirmReset: true, confirmProjectKey: state?.projectKey }
        : {};
      const res = (await invoke('seedDemoWorkspace', payload)) as {
        seededLots: number;
        createdIssueKey: string | null;
        twgSyncMessage: string;
      };
      setSimulation(null);
      setNotice({
        text: `Seeded ${res.seededLots} sample package release(s)${res.createdIssueKey ? ` and linked ${res.createdIssueKey}` : ''}. ${res.twgSyncMessage}`,
        linkUrl: res.createdIssueKey ? `/browse/${res.createdIssueKey}` : undefined,
        linkLabel: res.createdIssueKey ? `Open ${res.createdIssueKey}` : undefined,
      });
      emitLiveUpdate('DEMO_SEEDED', `Seeded ${res.seededLots} package releases`, 'success');
      await refreshDashboard();
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Demo seeding failed.');
      setBusy(false);
    }
  }

  async function handleCreateLot(payload: CreateLotFormPayload) {
    setBusy(true);
    setErrorMsg(null);
    setCreateModalError(null);
    try {
      const res = (await invoke('createLotAction', payload)) as {
        lot: { id: string; lotCode: string };
        linkedIssueKey: string | null;
        twgSyncMessage: string;
        warning?: string;
      };
      setShowCreateModal(false);
      setSimulation(null);
      setNotice({
        text: `Registered package release ${res.lot.lotCode}${res.linkedIssueKey ? ` and linked ${res.linkedIssueKey}` : ''}. ${res.twgSyncMessage}${res.warning ? ` (${res.warning})` : ''}`,
        linkUrl: res.linkedIssueKey ? `/browse/${res.linkedIssueKey}` : undefined,
        linkLabel: res.linkedIssueKey ? `Open ${res.linkedIssueKey}` : undefined,
      });
      emitLiveUpdate('LOT_CREATED', `Registered release ${res.lot.lotCode}`, 'success');
      await refreshDashboard(res.lot.id);
    } catch (err) {
      setCreateModalError(err instanceof Error ? err.message : 'Failed to register release.');
      setBusy(false);
    }
  }

  async function handleIngestSbom(rawBody: string) {
    if (sbomInFlightRef.current) return;
    sbomInFlightRef.current = true;
    setBusy(true);
    setErrorMsg(null);
    setSbomModalError(null);
    try {
      const res = (await invoke('ingestCycloneDxAction', { rawBody })) as {
        status: 'INGESTED' | 'RETRY_COMPLETED' | 'SKIPPED_COMPLETED';
        sbomId: string;
        lifecycleState: string;
        componentCount: number;
        edgeCount: number;
        createdLotIds?: string[];
        reusedLotIds?: string[];
      };
      if (res.lifecycleState !== 'COMPLETED') {
        setSbomModalError(
          `SBOM ingestion ended in ${res.lifecycleState} state (${res.sbomId}). Review Activity & Setup for details.`,
        );
        await refreshDashboard(selectedLotIdRef.current);
        return;
      }
      setShowSbomModal(false);
      setSimulation(null);
      const focusLot = res.createdLotIds?.[0] ?? res.reusedLotIds?.[0] ?? selectedLotIdRef.current;
      const actionVerb =
        res.status === 'SKIPPED_COMPLETED'
          ? 'Already ingested CycloneDX SBOM'
          : res.status === 'RETRY_COMPLETED'
            ? 'Recovered and completed CycloneDX SBOM'
            : 'Ingested CycloneDX SBOM';
      setNotice({
        text: `${actionVerb} ${res.sbomId}: ${res.componentCount} component(s), ${res.edgeCount} dependency edge(s).`,
      });
      emitLiveUpdate('SBOM_INGESTED', `SBOM ${res.sbomId} (${res.componentCount} components)`, 'success');
      selectTab('GRAPH');
      await refreshDashboard(focusLot || undefined);
    } catch (err) {
      const rawMessage = err instanceof Error ? err.message : 'Failed to ingest CycloneDX SBOM.';
      const cleanMessage = rawMessage.split(/\r?\n/)[0]?.slice(0, 280) || 'Failed to ingest CycloneDX SBOM.';
      setSbomModalError(cleanMessage);
      try {
        await refreshDashboard(selectedLotIdRef.current || undefined);
      } catch {
        // Keep primary SBOM error visible if follow-up refresh fails.
      }
    } finally {
      sbomInFlightRef.current = false;
      setBusy(false);
    }
  }

  async function handleLinkCurrentIssue() {
    const targetLotId = linkLotId || state?.dataset.lots[0]?.id;
    if (!state?.issueKey || !targetLotId) return;
    setBusy(true);
    setErrorMsg(null);
    try {
      const res = (await invoke('linkIssueToLotAction', {
        lotId: targetLotId,
        issueKey: state.issueKey,
      })) as { lotCode: string; issueKey: string };
      setSimulation(null);
      setNotice({ text: `Linked ${res.issueKey} to release ${res.lotCode}.` });
      await refreshDashboard(targetLotId);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Failed to link Jira issue.');
      setBusy(false);
    }
  }

  async function handleStatusChange(
    status: 'QUARANTINED' | 'CLEARED',
    targetLotId?: string,
    customReason?: string,
  ) {
    const lotId = targetLotId ?? selectedLotId;
    const lotCode = state?.dataset.lots.find((l) => l.id === lotId)?.lotCode ?? lotId;
    setBusy(true);
    setErrorMsg(null);
    const reasonText =
      (customReason ?? '').trim() || `Release gate set to ${formatLotStatus(status)} via RecallTwin`;
    try {
      await invoke('updateLotStatusAction', {
        lotId,
        status,
        reason: reasonText,
      });
      setConfirmHoldAction(null);
      setSimulation(null);
      const label = formatLotStatus(status);
      setNotice({ text: `Release ${lotCode} updated to ${label} (${reasonText}).` });
      emitLiveUpdate('STATUS_UPDATED', `${lotCode} marked ${label}`, status === 'QUARANTINED' ? 'warning' : 'success');
      await refreshDashboard(lotId);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Status update failed.');
      setBusy(false);
    }
  }

  async function handleSaveVulnerabilityPolicy(policy: VulnerabilityGatePolicy) {
    setBusy(true);
    setErrorMsg(null);
    try {
      const res = (await invoke('setVulnerabilityPolicyAction', { policy })) as {
        policy: VulnerabilityGatePolicy;
      };
      const sevSummary = res.policy.blockOnAffectedSeverities.length > 0
        ? res.policy.blockOnAffectedSeverities.join(', ')
        : 'none';
      setNotice({
        text:
          res.policy.mode === 'ENFORCE_POLICY'
            ? `Vulnerability gate policy saved: Enforce Gate (blocking severities: ${sevSummary}${res.policy.blockOnUnknownApplicability ? ', plus unknown applicability' : ''}).`
            : 'Vulnerability gate policy saved: Advisory Warning (non-blocking warnings enabled).',
      });
      await refreshDashboard(selectedLotId);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Failed to save vulnerability policy.');
      setBusy(false);
    }
  }

  async function handleTriageFinding(input: ManualTriageInput): Promise<boolean> {
    setBusy(true);
    setErrorMsg(null);
    try {
      await invoke('triageFindingAction', {
        findingId: input.findingId,
        applicabilityStatus: input.applicabilityStatus,
        recommendedUpgrade: input.recommendedUpgrade,
        analysisDetail: input.analysisDetail,
      });
      setNotice({ text: `Updated manual finding triage to ${input.applicabilityStatus}.` });
      await refreshDashboard(selectedLotId);
      return true;
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Failed to update finding triage.');
      setBusy(false);
      return false;
    }
  }

  const localBlast = useMemo(() => {
    if (!state || state.dataset.lots.length === 0) return state?.blast ?? null;
    try {
      return computeBlastRadius({ ...state.dataset, rootId: selectedLotId, maxHops });
    } catch {
      return state.blast;
    }
  }, [state, selectedLotId, maxHops]);

  const scenarioComparisons = useMemo(() => {
    if (!state || !localBlast) return [];
    const modes: Array<'REROUTE_BACKUP' | 'QUARANTINE_NOW' | 'DELAYED_RECALL'> = [
      'REROUTE_BACKUP',
      'QUARANTINE_NOW',
      'DELAYED_RECALL',
    ];
    return modes.map((scenario) =>
      simulateMitigation(localBlast, state.dataset.lots, state.dataset.suppliers, {
        scenario,
        targetLotId: selectedLotId,
        delayDays,
        containmentScopePct: scopePct,
      }),
    );
  }, [state, localBlast, selectedLotId, delayDays, scopePct]);

  const telemetry = useMemo(() => {
    if (!state || !localBlast) return null;
    const activeLot = state.dataset.lots.find((l) => l.id === selectedLotId);
    if (!activeLot) return null;
    const hasDossier =
      state.auditEvents.some(
        (e) =>
          (e.lot_id === selectedLotId || e.lot_id === activeLot.lotCode) &&
          e.action_type.includes('DOSSIER'),
      ) ||
      localBlast.affectedArtifacts.some(
        (a) => a.kind === 'CONFLUENCE_SOP' && a.externalKey.startsWith('8D-'),
      );
    const scopedIssues = getScopedLinkedJiraIssues({
      lotId: activeLot.id,
      lotCode: activeLot.lotCode,
      edges: state.dataset.edges,
      artifacts: state.dataset.artifacts,
      auditEvents: state.auditEvents,
    });
    const hasOwner =
      scopedIssues.some((iss) => Boolean(iss.ownerName)) ||
      localBlast.affectedArtifacts.some(
        (a) => a.kind === 'JIRA_ISSUE' && Boolean(a.ownerAccountId || a.ownerName),
      ) ||
      state.auditEvents.some(
        (e) =>
          (e.lot_id === selectedLotId || e.lot_id === activeLot.lotCode) &&
          e.action_type === 'SME_ASSIGNED',
      );
    return computePrecisionRecallTelemetry(activeLot, state.dataset, localBlast, {
      hasDossierEvent: hasDossier,
      hasAssignedSme: hasOwner,
      containmentScopePct: scopePct,
    });
  }, [state, localBlast, selectedLotId, scopePct]);

  const commandPaletteItems = useMemo(() => {
    if (!state) return [];
    const paletteLots = state.dataset.lots;
    const activeLot = paletteLots.find((l) => l.id === selectedLotId) ?? paletteLots[0];
    const activeIdentity = activeLot
      ? (state.packageIdentities ?? []).find((p) => p.lotId === activeLot.id)
      : undefined;
    const activeLabel = activeLot ? formatPackageDisplayName(activeLot, activeIdentity) : undefined;
    return buildCommandPaletteItems({
      lots: paletteLots,
      packageIdentities: state.packageIdentities ?? [],
      advisories: state.advisories ?? [],
      findings: state.packageFindings ?? [],
      activeLotId: activeLot?.id,
      activeLotLabel: activeLabel,
      projectKey: state.projectKey,
      hasBlast: Boolean(localBlast ?? state.blast),
    });
  }, [state, selectedLotId, localBlast]);

  async function handleBulkHold(targetIds: string[]): Promise<boolean> {
    if (targetIds.length === 0) return true;
    if (targetIds.length > MAX_BULK_HOLD_SELECTION) {
      setErrorMsg(
        `Batch hold supports at most ${MAX_BULK_HOLD_SELECTION} releases per request (${targetIds.length} selected). Deselect extra rows before retrying.`,
      );
      return false;
    }
    setBusy(true);
    setErrorMsg(null);
    try {
      const res = (await invoke('cascadeHoldLotsAction', {
        lotIds: targetIds,
        reason: 'Batch containment hold triggered from Releases view',
      })) as { quarantinedCount: number; lotCodes: string[] };
      setSimulation(null);
      const outcome = summarizeBulkHoldOutcome(targetIds.length, res);
      if (outcome.allSucceeded) {
        setNotice({ text: outcome.message });
      } else {
        setErrorMsg(outcome.message);
      }
      if (outcome.succeededCount > 0) {
        emitLiveUpdate('BULK_HOLD', `Release hold placed on ${res.lotCodes.join(', ')}`, 'warning');
      }
      await refreshDashboard(selectedLotId);
      return outcome.allSucceeded;
    } catch (err) {
      const partial = parsePartialBulkHoldError(targetIds.length, err);
      setErrorMsg(partial.message);
      if (partial.succeededCount > 0) {
        await refreshDashboard(selectedLotId);
      } else {
        setBusy(false);
      }
      return false;
    }
  }

  async function handleCascadeHold(targetIds: string[]) {
    if (targetIds.length === 0) return;
    setBusy(true);
    setErrorMsg(null);
    const activeLot = state?.dataset.lots.find((l) => l.id === selectedLotId);
    try {
      const res = (await invoke('cascadeHoldLotsAction', {
        lotIds: targetIds,
        reason: `Related release hold correlated with ${activeLot?.lotCode ?? selectedLotId}`,
      })) as { quarantinedCount: number; lotCodes: string[] };
      setSimulation(null);
      setNotice({
        text: `Placed ${res.quarantinedCount} related release(s) on hold: ${res.lotCodes.join(', ')}.`,
      });
      emitLiveUpdate('CASCADE_HOLD', `Related release hold applied: ${res.lotCodes.join(', ')}`, 'warning');
      await refreshDashboard(selectedLotId);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Unable to place related releases on hold.');
      setBusy(false);
    }
  }

  async function handleLinkIssueFromScanner(lotId: string, targetIssueKey: string) {
    setBusy(true);
    setErrorMsg(null);
    try {
      const res = (await invoke('linkIssueToLotAction', { lotId, issueKey: targetIssueKey })) as {
        lotCode: string;
        issueKey: string;
      };
      setNotice({
        text: `Linked Jira issue ${res.issueKey} to package release ${res.lotCode}.`,
        linkUrl: `/browse/${res.issueKey}`,
        linkLabel: `Open ${res.issueKey}`,
      });
      await refreshDashboard(lotId);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Failed to link issue.');
      setBusy(false);
    }
  }

  async function handleSpawnEightDPlan() {
    setBusy(true);
    setErrorMsg(null);
    const topSme = state?.twg.rankedSmes[0];
    try {
      const res = (await invoke('spawnEightDPlanAction', {
        lotId: selectedLotId,
        projectKey: state?.projectKey,
        assigneeAccountId: topSme?.accountId,
      })) as { lotCode: string; createdKeys: string[] };
      setNotice({
        text: `Created ${res.createdKeys.length} Jira remediation tasks (${res.createdKeys.join(', ')}) for ${res.lotCode}.`,
        linkUrl: res.createdKeys[0] ? `/browse/${res.createdKeys[0]}` : undefined,
        linkLabel: res.createdKeys[0] ? `Open ${res.createdKeys[0]}` : undefined,
      });
      await refreshDashboard(selectedLotId);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Failed to create remediation follow-up tasks.');
      setBusy(false);
    }
  }

  function handleExportReport(format: 'md' | 'json') {
    const activeLot = state?.dataset.lots.find((l) => l.id === selectedLotId);
    if (!localBlast || !activeLot) return;
    const isJson = format === 'json';
    const content = isJson
      ? JSON.stringify({ lot: activeLot, blast: localBlast, telemetry, scenarios: scenarioComparisons }, null, 2)
      : [
          `# RecallTwin Release Governance Report: ${activeLot.lotCode}`,
          `Generated: ${new Date().toISOString()}`,
          '',
          `- **Package:** ${activeLot.partNumber} (${activeLot.partName})`,
          `- **Gate Status:** ${activeLot.status} | **Priority:** ${localBlast.actionPriority} | **Impact Tier:** ${formatImpactTier(localBlast.fdaRecallClass)}`,
          `- **Risk Score:** ${localBlast.containmentRiskScore}/100 | **Ripple Index:** ${localBlast.rippleIndex}`,
          `- **Tracked Deployments:** ${localBlast.unitsAtRisk} | **Modeled SLA Exposure:** $${localBlast.estimatedRecallCostUsd.toLocaleString()}`,
          ...(telemetry
            ? [
                `- **Risk Index:** ${telemetry.fmea.rpn} (S${telemetry.fmea.severityScore} x O${telemetry.fmea.occurrenceScore} x D${telemetry.fmea.detectionScore}) | **Single-Source Risk:** ${telemetry.fmea.spofRiskPct}% | **Fallback Buffer:** ${telemetry.fmea.bufferHours} hrs | **Readiness:** ${telemetry.readinessPct}%`,
              ]
            : []),
          '',
          '## Affected Production Services',
          ...localBlast.affectedAssemblies.map(
            (a) => `- ${a.name} (${a.regulatedStandard}) - $${a.slaPenaltyPerDayUsd.toLocaleString()}/day SLA`,
          ),
          '',
          '## Modeled Response Options',
          ...scenarioComparisons.map(
            (s) => `- **${s.scenario}**: $${s.simulatedExposureUsd.toLocaleString()} (${s.recommendedDisposition}) - ${s.summary}`,
          ),
        ].join('\n');

    const safeFileSlug = activeLot.lotCode.toLowerCase().replace(/[^a-z0-9_-]+/g, '-');
    const blob = new Blob([content], { type: isJson ? 'application/json' : 'text/markdown' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = `recalltwin-${safeFileSlug}.${format}`;
    link.click();
    window.setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  function handleSimulate(scenario: 'QUARANTINE_NOW' | 'REROUTE_BACKUP' | 'DELAYED_RECALL') {
    if (!state || !localBlast) return;
    setErrorMsg(null);
    try {
      setSimulation(
        simulateMitigation(localBlast, state.dataset.lots, state.dataset.suppliers, {
          scenario,
          targetLotId: selectedLotId,
          delayDays,
          containmentScopePct: scopePct,
        }),
      );
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Simulation failed.');
    }
  }

  async function handlePublishDossier() {
    setBusy(true);
    setErrorMsg(null);
    try {
      const res = (await invoke('publishDossierAction', { lotId: selectedLotId })) as {
        published: boolean;
        errorReason?: string;
        page?: { id?: string; title: string; url: string };
      };
      setNotice(
        res.published && res.page
          ? {
              text: `Published Confluence Incident Report: ${res.page.title}`,
              linkUrl: res.page.id ? `content:${res.page.id}` : res.page.url,
              linkLabel: 'Open Report',
            }
          : {
              text: `Confluence publish unavailable${res.errorReason ? ` (${res.errorReason})` : ''}; markdown report available via Dependency graph & export.`,
            },
      );
      if (res.published) {
        emitLiveUpdate('DOSSIER_PUBLISHED', 'Published Incident Report to Confluence', 'success');
      }
      await refreshDashboard(selectedLotId);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Failed to publish incident report.');
      setBusy(false);
    }
  }

  async function handleAssignSme(
    accountId: string,
    displayName: string,
    rationale: string,
    targetIssueKey: string,
  ) {
    setBusy(true);
    setErrorMsg(null);
    try {
      const res = (await invoke('assignSmeToIssueAction', {
        lotId: selectedLotId,
        issueKey: targetIssueKey,
        assigneeAccountId: accountId,
        assigneeName: displayName,
        rationale,
      })) as { issueKey: string; assigneeName: string };
      setNotice({
        text: `Assigned ${res.assigneeName} as Containment Lead on ${res.issueKey}.`,
        linkUrl: `/browse/${res.issueKey}`,
        linkLabel: `Open ${res.issueKey}`,
      });
      emitLiveUpdate('SME_ASSIGNED', `Assigned ${res.assigneeName} to ${res.issueKey}`, 'info');
      await refreshDashboard(selectedLotId);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Failed to assign lead engineer.');
      setBusy(false);
    }
  }

  if (!state) {
    return (
      <main className="rt-page" style={{ maxWidth: 1120 }}>
        {errorMsg ? (
          <div className="rt-card">
            <div className="rt-banner rt-banner-error" role="alert">{errorMsg}</div>
            <button className="rt-btn rt-btn-primary" disabled={busy} onClick={() => void refreshDashboard()}>
              Retry loading RecallTwin
            </button>
          </div>
        ) : (
          <div className="rt-skeleton-box" aria-label="Loading RecallTwin workspace">
            <div className="rt-skeleton-line" style={{ width: '36%', height: 24 }} />
            <div className="rt-skeleton-line" style={{ width: '60%' }} />
            <div className="rt-skeleton-line" style={{ width: '100%', height: 96 }} />
          </div>
        )}
      </main>
    );
  }

  const lots = state.dataset.lots;
  const identityByLotId = new Map((state.packageIdentities ?? []).map((p) => [p.lotId, p]));
  const supplierById = new Map(state.dataset.suppliers.map((s) => [s.id, s]));
  const sbomsById = new Map((state.sbomDocuments ?? []).map((d) => [d.id, d]));
  const hasWorkspaceData =
    lots.length > 0 || state.dataset.suppliers.length > 0 || state.dataset.assemblies.length > 0;
  const currentLot = lots.find((l) => l.id === selectedLotId) ?? lots[0];
  const currentIdentity = currentLot ? identityByLotId.get(currentLot.id) : undefined;
  const currentSupplier = currentLot ? supplierById.get(currentLot.supplierId) : undefined;
  const blast = localBlast ?? state.blast;

  if (moduleKey === 'recalltwin-issue-panel') {
    return (
      <JiraIssuePanel
        state={state}
        currentLot={currentLot}
        currentIdentity={currentIdentity}
        currentSupplier={currentSupplier}
        blast={blast}
        identityByLotId={identityByLotId}
        sbomsById={sbomsById}
        linkLotId={linkLotId}
        onChangeLinkLotId={setLinkLotId}
        onLinkCurrentIssue={handleLinkCurrentIssue}
        confirmHoldAction={confirmHoldAction}
        onSetConfirmHoldAction={setConfirmHoldAction}
        onStatusChange={(status) => handleStatusChange(status)}
        onAssignLead={handleAssignSme}
        onPublishSummary={handlePublishDossier}
        onSeedDemo={handleSeedDemo}
        onOpenSafeUrl={openSafeUrl}
        busy={busy}
        errorMsg={errorMsg}
        notice={notice}
      />
    );
  }

  const activeWorkspace = resolveWorkspaceForTab(activeTab);
  const releaseSubView = resolveReleaseSubView(activeTab);
  const openFindingsCount = (state.packageFindings ?? []).filter(
    (f) => f.applicabilityStatus === 'AFFECTED' || f.applicabilityStatus === 'UNKNOWN',
  ).length;
  const syncText = formatSyncChipLabel(lastSyncedAt, state.projectKey);

  function handleInspectFinding(finding: PackageFindingRecord, lotCode?: string) {
    const adv = (state?.advisories ?? []).find((a) => a.id === finding.advisoryId);
    const sev = adv?.primarySeverity;
    if (sev === 'CRITICAL' || sev === 'HIGH' || sev === 'MEDIUM' || sev === 'LOW') {
      setFindingSeverityFilter(sev);
    }
    setFindingsFilterText(adv?.primaryId ?? lotCode ?? finding.lotId);
    setFocusedFindingId(finding.id);
    selectTab('VULNS');
  }

  function handleSelectPaletteItem(item: CommandPaletteItem) {
    setCommandPaletteOpen(false);
    if (item.category === 'RELEASE' && item.lotId) {
      setReleaseHealthFilter('ALL');
      setSelectedLotId(item.lotId);
      setSelectedNodeId(item.lotId);
      setSimulation(null);
      selectTab('GRAPH');
      return;
    }
    if (item.category === 'FINDING' && item.findingId) {
      const targetFinding = (state?.packageFindings ?? []).find((f) => f.id === item.findingId);
      if (targetFinding) {
        const matchedLot = lots.find((l) => l.id === targetFinding.lotId);
        handleInspectFinding(targetFinding, matchedLot?.lotCode);
      }
      return;
    }
    if (item.actionId === 'IMPORT_SBOM') {
      setSbomModalError(null);
      setShowSbomModal(true);
      return;
    }
    if (item.actionId === 'DEPENDENCY_GRAPH') {
      selectTab('GRAPH');
      setExternalGraphTrigger((n) => n + 1);
      return;
    }
    if (item.actionId === 'COMPARE_OPTIONS') {
      selectTab('GRAPH');
      setExternalSimulatorTrigger((n) => n + 1);
      return;
    }
    if (item.actionId === 'CREATE_JIRA_TASK') {
      void handleSpawnEightDPlan();
      return;
    }
    if (item.actionId === 'VIEW_AUDIT_LOG') {
      setAuditFilterText(currentLot?.lotCode ?? '');
      selectTab('AUDIT');
    }
  }

  return (
    <div className="rt-shell">
      <header className="rt-topnav">
        <div className="rt-topnav-inner">
          <div className="rt-topnav-left">
            <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
              <span className="rt-brand">
                <svg width="20" height="20" viewBox="0 0 24 24" fill="none" aria-hidden="true">
                  <rect width="24" height="24" rx="6" fill="#0C66E4" />
                  <circle cx="8" cy="12" r="2.2" fill="#FFFFFF" />
                  <circle cx="16" cy="8" r="2.2" fill="#FFFFFF" />
                  <circle cx="16" cy="16" r="2.2" fill="#FFFFFF" />
                  <path d="M10 11L14 9M10 13L14 15" stroke="#FFFFFF" strokeWidth="1.6" strokeLinecap="round" />
                </svg>
                <span>RecallTwin</span>
              </span>
              {state.projectKey && state.projectKey !== 'GLOBAL' && (
                <span className="rt-project-pill">Project {state.projectKey}</span>
              )}
            </div>
          </div>

          <nav className="rt-nav-tabs" aria-label="Primary workspaces">
            {PRIMARY_WORKSPACES.map((item) => {
              const isActive = activeWorkspace === item.workspace;
              const badgeCount =
                item.workspace === 'RELEASES'
                  ? lots.length
                  : item.workspace === 'SECURITY'
                    ? openFindingsCount
                    : state.auditTotalCount ?? state.auditEvents.length;
              return (
                <button
                  key={item.workspace}
                  type="button"
                  aria-current={isActive ? 'page' : undefined}
                  className={`rt-nav-tab ${isActive ? 'rt-nav-tab-active' : ''}`}
                  onClick={() => selectWorkspace(item.workspace)}
                >
                  <span>{item.label}</span>
                  {badgeCount > 0 && <span className="rt-nav-badge">{badgeCount}</span>}
                </button>
              );
            })}
          </nav>

          <div className="rt-topnav-right">
            <span className="rt-sync-status" title="Last state refresh from Jira and RecallTwin storage">
              <span className="rt-live-dot" aria-hidden="true" />
              <span>{syncText}</span>
            </span>
            {rovoAvailable && (
              <button
                type="button"
                className="rt-btn rt-btn-compact"
                onClick={() =>
                  void rovo.open({
                    type: 'forge',
                    agentName: 'RecallTwin Release Agent',
                    agentKey: 'recalltwin-capa-agent',
                    prompt: `Trace dependency risk and recommend containment steps for ${currentLot?.lotCode ?? selectedLotId} (${currentLot?.partNumber ?? ''}).`,
                  })
                }
              >
                Ask Rovo
              </button>
            )}
            <button
              type="button"
              className="rt-btn rt-btn-compact"
              disabled={busy}
              onClick={() => void refreshDashboard(selectedLotId)}
              title="Refresh project state from Jira and SQL"
            >
              Sync
            </button>
          </div>
        </div>
      </header>

      <main className="rt-page">
        {errorMsg && (
          <div className="rt-banner rt-banner-error" role="alert">
            {errorMsg}
          </div>
        )}
        {notice && (
          <div className="rt-banner" role="status" style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 12 }}>
            <span>{notice.text}</span>
            {notice.linkUrl && (
              <button type="button" className="rt-link-btn" onClick={() => void openSafeUrl(notice.linkUrl)}>
                {notice.linkLabel ?? 'Open in Atlassian'}
              </button>
            )}
          </div>
        )}

        {showCreateModal && (
          <LotManagerModal
            suppliers={state.dataset.suppliers}
            assemblies={state.dataset.assemblies}
            busy={busy}
            submitError={createModalError}
            onClose={() => {
              setCreateModalError(null);
              setShowCreateModal(false);
            }}
            onSubmit={handleCreateLot}
          />
        )}

        {showSbomModal && (
          <SbomImportModal
            busy={busy}
            submitError={sbomModalError}
            onClose={() => {
              setSbomModalError(null);
              setShowSbomModal(false);
            }}
            onSubmit={handleIngestSbom}
          />
        )}

        <CommandPaletteModal
          open={commandPaletteOpen}
          items={commandPaletteItems}
          onClose={() => setCommandPaletteOpen(false)}
          onSelectItem={handleSelectPaletteItem}
        />

        {activeWorkspace === 'SECURITY' && (
          <VulnerabilityPolicyPanel
            lots={lots}
            packageIdentities={state.packageIdentities}
            advisories={state.advisories ?? []}
            packageFindings={state.packageFindings ?? []}
            vulnerabilityPolicy={state.vulnerabilityPolicy}
            vulnerabilityPolicyCorrupt={state.vulnerabilityPolicyCorrupt}
            vulnerabilityPolicyError={state.vulnerabilityPolicyError}
            workflowGateStatus={state.workflowGateStatus}
            projectKey={state.projectKey}
            initialFilterText={findingsFilterText}
            severityFilter={findingSeverityFilter}
            onChangeSeverityFilter={setFindingSeverityFilter}
            focusedFindingId={focusedFindingId}
            onClearFocusedFinding={() => setFocusedFindingId(null)}
            busy={busy}
            onSaveVulnerabilityPolicy={handleSaveVulnerabilityPolicy}
            onTriageFinding={handleTriageFinding}
            onFocusLot={(lotId) => {
              setSelectedLotId(lotId);
              setSelectedNodeId(lotId);
              setSimulation(null);
              selectTab('GRAPH');
            }}
            onOpenSbomImport={() => {
              setSbomModalError(null);
              setShowSbomModal(true);
            }}
          />
        )}

        {activeWorkspace === 'ACTIVITY' && (
          <McpConsolePanel
            lots={lots}
            packageIdentities={state.packageIdentities}
            sbomDocuments={state.sbomDocuments ?? []}
            selectedLotId={selectedLotId}
            issueKey={state.issueKey}
            projectKey={state.projectKey}
            auditEvents={state.auditEvents}
            auditTotalCount={state.auditTotalCount}
            auditHasMore={state.auditHasMore}
            twg={state.twg}
            busy={busy}
            hasWorkspaceData={hasWorkspaceData}
            initialAuditFilter={auditFilterText}
            onOpenSbomImport={() => {
              setSbomModalError(null);
              setShowSbomModal(true);
            }}
            onSeedDemo={handleSeedDemo}
          />
        )}

        {activeWorkspace === 'RELEASES' && (
          lots.length === 0 || !blast ? (
            <div style={{ display: 'grid', gap: 16 }}>
              <div className="rt-page-header" style={{ marginBottom: 0 }}>
                <div>
                  <h1 className="rt-title">Set up release governance</h1>
                  <p className="rt-subtitle">
                    Import a CycloneDX package list (SBOM) or add a package release to evaluate service impact and Jira clearance checks.
                  </p>
                </div>
              </div>

              <div className="rt-card">
                <div className="rt-onboarding-grid" style={{ marginTop: 0 }}>
                  <div className="rt-setup-card">
                    <div>
                      <h2 style={{ margin: '0 0 6px', fontSize: 15, fontWeight: 600, color: 'var(--rt-ink)' }}>
                        1. Import a package list (SBOM)
                      </h2>
                      <p style={{ fontSize: 13, color: 'var(--rt-ink-subtle)', margin: 0 }}>
                        Upload a CycloneDX 1.4–1.6 JSON file to identify packages, affected services, and known security advisories automatically.
                      </p>
                    </div>
                    <div>
                      <button
                        type="button"
                        className="rt-btn rt-btn-primary"
                        disabled={busy}
                        onClick={() => {
                          setSbomModalError(null);
                          setShowSbomModal(true);
                        }}
                      >
                        Import SBOM
                      </button>
                    </div>
                  </div>

                  <div className="rt-setup-card">
                    <div>
                      <h2 style={{ margin: '0 0 6px', fontSize: 15, fontWeight: 600, color: 'var(--rt-ink)' }}>
                        2. Add a release manually
                      </h2>
                      <p style={{ fontSize: 13, color: 'var(--rt-ink-subtle)', margin: 0 }}>
                        Register an individual package by name, version, source, and affected service without an SBOM file.
                      </p>
                    </div>
                    <div>
                      <button
                        type="button"
                        className="rt-btn"
                        disabled={busy}
                        onClick={() => {
                          setCreateModalError(null);
                          setShowCreateModal(true);
                        }}
                      >
                        + Add release
                      </button>
                    </div>
                  </div>

                  <div className="rt-setup-card" style={{ gridColumn: '1 / -1' }}>
                    <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: 12 }}>
                      <div>
                        <h3 style={{ margin: '0 0 4px', fontSize: 14, fontWeight: 600, color: 'var(--rt-ink)' }}>
                          Optional demo dataset
                        </h3>
                        <p style={{ fontSize: 12.5, color: 'var(--rt-ink-muted)', margin: 0 }}>
                          Load 4 pre-built sample packages and services for exploration only (writes demo records into this project).
                        </p>
                      </div>
                      <button
                        type="button"
                        className="rt-btn rt-btn-compact"
                        disabled={busy}
                        onClick={() => void handleSeedDemo(false)}
                      >
                        Load Demo Dataset
                      </button>
                    </div>
                  </div>
                </div>
              </div>

              {(state.sbomDocuments?.length ?? 0) > 0 && (
                <div className="rt-card">
                  <h3 style={{ margin: '0 0 10px', fontSize: 15, fontWeight: 600, color: 'var(--rt-ink)' }}>
                    Recent SBOM ingestion records ({state.sbomDocuments?.length ?? 0})
                  </h3>
                  <div className="rt-table-scroll">
                    <table className="rt-table">
                      <thead>
                        <tr>
                          <th scope="col">Document ID</th>
                          <th scope="col">Serial / Version</th>
                          <th scope="col">Lifecycle</th>
                          <th scope="col">Summary</th>
                        </tr>
                      </thead>
                      <tbody>
                        {(state.sbomDocuments ?? []).map((doc) => (
                          <tr key={doc.id}>
                            <td><span className="rt-mono-chip">{doc.id}</span></td>
                            <td>{doc.serialNumber ?? 'No serial'} · v{doc.bomVersion}</td>
                            <td>
                              <span
                                className={`rt-badge ${
                                  doc.lifecycleState === 'COMPLETED'
                                    ? 'rt-badge-CLEARED'
                                    : doc.lifecycleState === 'FAILED'
                                      ? 'rt-badge-QUARANTINED'
                                      : 'rt-badge-AT_RISK'
                                }`}
                              >
                                {doc.lifecycleState}
                              </span>
                            </td>
                            <td style={{ fontSize: 12, color: doc.errorSummary ? 'var(--rt-danger-ink)' : 'var(--rt-ink-subtle)' }}>
                              {doc.errorSummary ?? `${doc.componentCount} component(s), ${doc.edgeCount} edge(s)`}
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                </div>
              )}
            </div>
          ) : (
            <ReleasesWorkspace
              dataset={state.dataset}
              selectedLotId={selectedLotId}
              selectedNodeId={selectedNodeId}
              maxHops={maxHops}
              subView={releaseSubView}
              projectKey={state.projectKey}
              packageIdentities={state.packageIdentities ?? []}
              sbomDocuments={state.sbomDocuments ?? []}
              sbomComponents={state.sbomComponents ?? []}
              edgeEvidence={state.edgeEvidence ?? []}
              advisories={state.advisories ?? []}
              packageFindings={state.packageFindings ?? []}
              vulnerabilityPolicy={state.vulnerabilityPolicy}
              vulnerabilityPolicyCorrupt={state.vulnerabilityPolicyCorrupt}
              auditEvents={state.auditEvents}
              twg={state.twg}
              blast={blast}
              telemetry={telemetry}
              delayDays={delayDays}
              scopePct={scopePct}
              simulation={simulation}
              comparisons={scenarioComparisons}
              busy={busy}
              searchInputRef={searchInputRef}
              healthFilter={releaseHealthFilter}
              onChangeHealthFilter={setReleaseHealthFilter}
              severityFilter={findingSeverityFilter}
              onChangeSeverityFilter={setFindingSeverityFilter}
              externalGraphTrigger={externalGraphTrigger}
              externalSimulatorTrigger={externalSimulatorTrigger}
              onSelectLot={(lotId) => {
                setSelectedLotId(lotId);
                setSelectedNodeId(lotId);
                setSimulation(null);
              }}
              onSelectNode={(nodeId) => setSelectedNodeId(nodeId)}
              onChangeMaxHops={(hops) => setMaxHops(hops)}
              onStatusChange={handleStatusChange}
              onBulkHold={handleBulkHold}
              onCascadeHold={handleCascadeHold}
              onLinkIssue={handleLinkIssueFromScanner}
              onAssignSme={handleAssignSme}
              onSpawnTasks={handleSpawnEightDPlan}
              onPublishReport={handlePublishDossier}
              onSimulate={handleSimulate}
              onDelayDaysChange={(days) => {
                setDelayDays(days);
                if (simulation) {
                  setSimulation(
                    simulateMitigation(localBlast!, state.dataset.lots, state.dataset.suppliers, {
                      scenario: simulation.scenario,
                      targetLotId: selectedLotId,
                      delayDays: days,
                      containmentScopePct: scopePct,
                    }),
                  );
                }
              }}
              onScopePctChange={(pct) => {
                setScopePct(pct);
                if (simulation) {
                  setSimulation(
                    simulateMitigation(localBlast!, state.dataset.lots, state.dataset.suppliers, {
                      scenario: simulation.scenario,
                      targetLotId: selectedLotId,
                      delayDays,
                      containmentScopePct: pct,
                    }),
                  );
                }
              }}
              onExportReport={handleExportReport}
              onOpenSecurityInbox={(lotCode) => {
                setFindingsFilterText(lotCode);
                selectTab('VULNS');
              }}
              onInspectFinding={handleInspectFinding}
              onOpenCommandPalette={() => setCommandPaletteOpen(true)}
              onOpenActivityLog={(lotFilter) => {
                setAuditFilterText(lotFilter ?? '');
                selectTab('AUDIT');
              }}
              onOpenSbomImport={() => {
                setSbomModalError(null);
                setShowSbomModal(true);
              }}
              onOpenAddRelease={() => {
                setCreateModalError(null);
                setShowCreateModal(true);
              }}
              onOpenSafeUrl={openSafeUrl}
            />
          )
        )}
      </main>
    </div>
  );
};
