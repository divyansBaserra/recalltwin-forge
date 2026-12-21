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
import { RefreshIcon } from './components/UiIcons';
import { VulnerabilityPolicyPanel } from './components/VulnerabilityPolicyPanel';
import {
  ComponentLot,
  DashboardState,
  PackageFindingRecord,
  SimulationDelta,
  VulnerabilityGatePolicy,
} from './types';
import {
  formatImpactTier,
  formatLotStatus,
  formatPackageDisplayName,
  formatPackageParts,
} from './utils/editorialFormat';
import {
  classifyIssuePanelError,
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
  const spawnTasksInFlightRef = useRef<boolean>(false);
  const [linkLotId, setLinkLotId] = useState<string>('');
  const [delayDays, setDelayDays] = useState<number>(7);
  const [scopePct, setScopePct] = useState<number>(100);
  const [simulation, setSimulation] = useState<SimulationDelta | null>(null);
  const [simulationError, setSimulationError] = useState<string | null>(null);
  const [activeTab, setActiveTab] = useState<TabKey>('GRAPH');
  const [releaseHealthFilter, setReleaseHealthFilter] = useState<ReleaseHealthFilter>('ALL');
  const [findingSeverityFilter, setFindingSeverityFilter] = useState<SeverityFilter>('ALL');
  const [findingsFilterText, setFindingsFilterText] = useState<string | undefined>(undefined);
  const [focusedFindingId, setFocusedFindingId] = useState<string | null>(null);
  const [auditFilterText, setAuditFilterText] = useState<string | undefined>(undefined);
  const [auditFilterToken, setAuditFilterToken] = useState<number>(0);
  const [activityFocusTarget, setActivityFocusTarget] = useState<'SBOM_DOCUMENTS' | null>(null);
  const [activityFocusToken, setActivityFocusToken] = useState<number>(0);
  const [commandPaletteOpen, setCommandPaletteOpen] = useState<boolean>(false);
  const [externalGraphTrigger, setExternalGraphTrigger] = useState<number>(0);
  const [externalSimulatorTrigger, setExternalSimulatorTrigger] = useState<number>(0);
  const [externalConfirmTaskTrigger, setExternalConfirmTaskTrigger] = useState<number>(0);
  const [confirmHoldAction, setConfirmHoldAction] = useState<'QUARANTINED' | 'CLEARED' | null>(null);
  const [busy, setBusy] = useState<boolean>(false);
  const [notice, setNotice] = useState<{
    text: string;
    linkUrl?: string;
    linkLabel?: string;
    actionLabel?: string;
    onAction?: () => void;
    durationMs?: number;
  } | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [lastSyncedAt, setLastSyncedAt] = useState<string>('');
  const [rovoAvailable, setRovoAvailable] = useState<boolean>(false);
  const [confirmEmptyDemo, setConfirmEmptyDemo] = useState<boolean>(false);
  const [policyHasUnsavedChanges, setPolicyHasUnsavedChanges] = useState<boolean>(false);
  const [pendingPolicyLeaveAction, setPendingPolicyLeaveAction] = useState<{
    destinationLabel: string;
    run: () => void;
  } | null>(null);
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

  function guardPolicyLeave(destinationLabel: string, action: () => void) {
    if (resolveWorkspaceForTab(activeTab) === 'SECURITY' && policyHasUnsavedChanges) {
      setPendingPolicyLeaveAction({ destinationLabel, run: action });
      return;
    }
    action();
  }

  function openActivityTab(filter = '', focusTarget: 'SBOM_DOCUMENTS' | null = null) {
    setAuditFilterText(filter);
    setAuditFilterToken((n) => n + 1);
    setActivityFocusTarget(focusTarget);
    if (focusTarget) {
      setActivityFocusToken((n) => n + 1);
    }
    selectTab('AUDIT');
  }

  function selectWorkspace(workspace: WorkspaceKey) {
    if (workspace === 'SECURITY') {
      selectTab('VULNS', activeTab !== 'VULNS');
      return;
    }
    if (workspace === 'ACTIVITY') {
      guardPolicyLeave('Activity & setup', () => {
        openActivityTab('');
      });
      return;
    }
    guardPolicyLeave('Releases', () => {
      selectTab('GRAPH');
    });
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
        setLastSyncedAt(new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }));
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
    window.addEventListener('keydown', onKeyDown);

    return () => {
      document.removeEventListener('visibilitychange', onVisibility);
      window.removeEventListener('keydown', onKeyDown);
      if (bc) bc.close();
      if (unsubJira) void unsubJira();
      if (unsubLocal) void unsubLocal();
    };
  }, []);

  const isSecurityWorkspaceActive = resolveWorkspaceForTab(activeTab) === 'SECURITY';
  useEffect(() => {
    if (!policyHasUnsavedChanges || !isSecurityWorkspaceActive) {
      setPendingPolicyLeaveAction(null);
      return;
    }
    const onBeforeUnload = (event: BeforeUnloadEvent) => {
      event.preventDefault();
      event.returnValue = '';
    };
    window.addEventListener('beforeunload', onBeforeUnload);
    return () => window.removeEventListener('beforeunload', onBeforeUnload);
  }, [policyHasUnsavedChanges, isSecurityWorkspaceActive]);

  useEffect(() => {
    if (!notice) return;
    const timer = window.setTimeout(() => {
      setNotice(null);
    }, notice.durationMs ?? 4000);
    return () => window.clearTimeout(timer);
  }, [notice]);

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

  async function handleOpenCommandCenter(options?: { tab?: 'GRAPH' | 'VULNS'; lotId?: string }) {
    try {
      const qs = new URLSearchParams();
      if (options?.tab) qs.set('tab', options.tab);
      if (options?.lotId) qs.set('lot', options.lotId);
      const search = qs.toString();
      const moduleTarget = ((NavigationTarget as Record<string, string>).Module ?? 'module') as typeof NavigationTarget.Module;
      await router.open({
        target: moduleTarget,
        moduleKey: 'recalltwin-command-center',
        ...(state?.projectKey && state.projectKey !== 'GLOBAL' ? { projectKey: state.projectKey } : {}),
        ...(search ? { path: `?${search}` } : {}),
      });
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Unable to open RecallTwin Command Center.');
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
      const pkgLabel = res.componentCount === 1 ? 'package' : 'packages';
      const actionLabel =
        res.status === 'SKIPPED_COMPLETED'
          ? 'Duplicate SBOM skipped: already imported'
          : res.status === 'RETRY_COMPLETED'
            ? 'Recovered SBOM import'
            : 'Imported SBOM';
      const detailSuffix =
        res.status === 'SKIPPED_COMPLETED'
          ? `${res.componentCount} ${pkgLabel} unchanged`
          : `${res.componentCount} ${pkgLabel}`;
      setNotice({
        text: `${actionLabel} (${detailSuffix}).`,
        durationMs: 5000,
        actionLabel: 'View SBOMs',
        onAction: () => {
          openActivityTab('');
        },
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
    status: ComponentLot['status'],
    targetLotId?: string,
    customReason?: string,
    skipUndo = false,
  ) {
    const lotId = targetLotId ?? selectedLotId;
    const targetLot = state?.dataset.lots.find((l) => l.id === lotId);
    const previousStatus = targetLot?.status;
    const lotCode = targetLot?.lotCode ?? lotId;
    const targetIdentity = targetLot
      ? (state?.packageIdentities ?? []).find((p) => p.lotId === targetLot.id)
      : undefined;
    const pkgDisplay = targetLot ? formatPackageDisplayName(targetLot, targetIdentity) : lotCode;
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
      const label = status === 'QUARANTINED' ? 'On hold' : status === 'AT_RISK' ? 'Needs review' : 'Ready';
      const canUndo = !skipUndo && previousStatus && previousStatus !== status;
      setNotice({
        text: `${pkgDisplay} moved to ${label}`,
        durationMs: 5000,
        ...(canUndo
          ? {
              actionLabel: 'Undo',
              onAction: () => {
                void handleStatusChange(
                  previousStatus,
                  lotId,
                  `Reverted ${pkgDisplay} status`,
                  true,
                );
              },
            }
          : {}),
      });
      emitLiveUpdate('STATUS_UPDATED', `${lotCode} marked ${label}`, status === 'QUARANTINED' ? 'warning' : 'success');
      await refreshDashboard(lotId);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Status update failed.');
      setBusy(false);
    }
  }

  async function handleSaveVulnerabilityPolicy(
    policy: VulnerabilityGatePolicy,
  ): Promise<{ ok: boolean; error?: string }> {
    setBusy(true);
    setErrorMsg(null);
    try {
      const res = (await invoke('setVulnerabilityPolicyAction', { policy })) as {
        policy: VulnerabilityGatePolicy;
      };
      const sevSummary = res.policy.blockOnAffectedSeverities.length > 0
        ? res.policy.blockOnAffectedSeverities.join(', ')
        : 'none';
      setPolicyHasUnsavedChanges(false);
      setPendingPolicyLeaveAction(null);
      setNotice({
        text:
          res.policy.mode === 'ENFORCE_POLICY'
            ? `Release gate saved: Block releases (severities: ${sevSummary}${res.policy.blockOnUnknownApplicability ? ', unknown applicability' : ''}).`
            : 'Release gate saved: Warn only.',
      });
      await refreshDashboard(selectedLotId);
      return { ok: true };
    } catch (err) {
      const message = err instanceof Error && err.message.trim()
        ? err.message
        : 'Failed to save vulnerability policy.';
      setErrorMsg(message);
      setBusy(false);
      return { ok: false, error: message };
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

  async function handleSpawnEightDPlan(mode: 'SINGLE_TASK' | 'THREE_STEP_PLAN' = 'THREE_STEP_PLAN') {
    if (spawnTasksInFlightRef.current) return;
    spawnTasksInFlightRef.current = true;
    setBusy(true);
    setErrorMsg(null);
    const topSme = state?.twg.rankedSmes[0];
    try {
      const res = (await invoke('spawnEightDPlanAction', {
        lotId: selectedLotId,
        projectKey: state?.projectKey,
        assigneeAccountId: topSme?.accountId,
        mode,
      })) as { lotCode: string; createdKeys: string[] };
      const label =
        mode === 'SINGLE_TASK'
          ? `Created Jira task (${res.createdKeys.join(', ')}) for ${res.lotCode}.`
          : `Created 3-step remediation plan (${res.createdKeys.join(', ')}) for ${res.lotCode}.`;
      setNotice({
        text: label,
        linkUrl: res.createdKeys[0] ? `/browse/${res.createdKeys[0]}` : undefined,
        linkLabel: res.createdKeys[0] ? `Open ${res.createdKeys[0]}` : undefined,
      });
      await refreshDashboard(selectedLotId);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Failed to create Jira follow-up tasks.');
      setBusy(false);
    } finally {
      spawnTasksInFlightRef.current = false;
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
    if (!state || !localBlast) {
      setSimulationError('Release dependency impact is not available yet. Try refreshing the project.');
      return;
    }
    setErrorMsg(null);
    setSimulationError(null);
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
      const msg = err instanceof Error ? err.message : 'Simulation failed.';
      setSimulationError(msg);
      setErrorMsg(msg);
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
    if (moduleKey === 'recalltwin-issue-panel') {
      if (errorMsg) {
        const classified = classifyIssuePanelError(errorMsg);
        return (
          <div className="rt-issue-shell">
            <div className="rt-issue-card">
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 8 }}>
                <strong style={{ fontSize: 13.5, color: 'var(--rt-ink)' }}>{classified.title}</strong>
                <span className="rt-badge rt-badge-QUARANTINED">
                  {classified.kind === 'PERMISSION_DENIED' ? 'Permission denied' : 'Load error'}
                </span>
              </div>
              <div className="rt-banner rt-banner-error" role="alert" style={{ marginBottom: 0 }}>
                {classified.summary}
              </div>
              <p style={{ margin: 0, fontSize: 12, color: 'var(--rt-ink-subtle)' }}>
                {classified.guidance}
              </p>
              <button
                type="button"
                className="rt-btn rt-btn-primary rt-btn-compact"
                disabled={busy}
                onClick={() => void refreshDashboard()}
              >
                {busy ? 'Retrying...' : 'Retry loading release gate'}
              </button>
            </div>
          </div>
        );
      }
      return (
        <div className="rt-issue-shell" aria-label="Loading RecallTwin release gate" aria-busy="true">
          <div className="rt-issue-card">
            <div className="rt-skeleton-bar" style={{ width: '58%', height: 16 }} />
            <div className="rt-skeleton-bar" style={{ width: '88%', height: 34 }} />
            <div className="rt-skeleton-bar" style={{ width: '72%', height: 14 }} />
          </div>
        </div>
      );
    }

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
          <div className="rt-skeleton-shell" aria-label="Loading RecallTwin workspace" aria-busy="true">
            <div className="rt-skeleton-header">
              <div className="rt-skeleton-bar" style={{ width: 160, height: 22 }} />
              <div className="rt-skeleton-bar" style={{ width: 220, height: 28 }} />
            </div>
            <div className="rt-skeleton-box">
              {[0, 1, 2].map((row) => (
                <div key={row} className="rt-skeleton-table-row">
                  <span className="rt-skeleton-bar" style={{ width: '28%' }} />
                  <span className="rt-skeleton-bar" style={{ width: '16%' }} />
                  <span className="rt-skeleton-bar" style={{ width: '22%' }} />
                  <span className="rt-skeleton-bar" style={{ width: '18%' }} />
                </div>
              ))}
            </div>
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
        onSelectLinkedLot={async (lotId) => {
          setSelectedLotId(lotId);
          setSelectedNodeId(lotId);
          setConfirmHoldAction(null);
          await refreshDashboard(lotId);
        }}
        confirmHoldAction={confirmHoldAction}
        onSetConfirmHoldAction={setConfirmHoldAction}
        onStatusChange={(status, lotId) => handleStatusChange(status, lotId)}
        onAssignLead={handleAssignSme}
        onPublishSummary={handlePublishDossier}
        onSeedDemo={handleSeedDemo}
        onOpenCommandCenter={handleOpenCommandCenter}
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
  const syncLabel = lastSyncedAt
    ? `Synced at ${lastSyncedAt}`
    : formatSyncChipLabel(lastSyncedAt, state.projectKey);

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
      const targetId = item.lotId;
      guardPolicyLeave('Releases', () => {
        setReleaseHealthFilter('ALL');
        setSelectedLotId(targetId);
        setSelectedNodeId(targetId);
        setSimulation(null);
        selectTab('GRAPH');
      });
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
      guardPolicyLeave('Dependency graph', () => {
        selectTab('GRAPH');
        setExternalGraphTrigger((n) => n + 1);
      });
      return;
    }
    if (item.actionId === 'COMPARE_OPTIONS') {
      guardPolicyLeave('Fix options', () => {
        selectTab('GRAPH');
        setExternalSimulatorTrigger((n) => n + 1);
      });
      return;
    }
    if (item.actionId === 'CREATE_JIRA_TASK') {
      guardPolicyLeave('Releases', () => {
        selectTab('GRAPH');
        setExternalConfirmTaskTrigger((n) => n + 1);
      });
      return;
    }
    if (item.actionId === 'VIEW_AUDIT_LOG') {
      guardPolicyLeave('Activity & setup', () => {
        const readableFilter = currentLot
          ? formatPackageParts(currentLot, currentIdentity).baseName || currentLot.lotCode
          : '';
        openActivityTab(readableFilter);
      });
    }
  }

  return (
    <div className="rt-shell">
      <header className="rt-app-header">
        <div className="rt-header-top">
          <div className="rt-header-title-group">
            <h1 className="rt-app-title">RecallTwin</h1>
            {state.projectKey && state.projectKey !== 'GLOBAL' && (
              <span className="rt-project-pill">Project {state.projectKey}</span>
            )}
          </div>

          <div className="rt-header-sync">
            <span className="rt-sync-status" title="Last state refresh from Jira and RecallTwin storage">
              {syncLabel}
            </span>
            <button
              type="button"
              className="rt-icon-square-btn"
              disabled={busy}
              onClick={() => void refreshDashboard(selectedLotId)}
              title="Refresh project state"
              aria-label="Sync project state"
            >
              <RefreshIcon size={15} />
            </button>
          </div>
        </div>

        <div className="rt-tab-bar">
          <nav className="rt-nav-tabs" aria-label="Primary workspaces">
            {PRIMARY_WORKSPACES.map((item) => {
              const isActive = activeWorkspace === item.workspace;
              const tabLabel =
                item.workspace === 'RELEASES'
                  ? `${item.label} (${lots.length})`
                  : item.workspace === 'SECURITY'
                    ? `${item.label} (${openFindingsCount})`
                    : item.label;
              return (
                <button
                  key={item.workspace}
                  type="button"
                  aria-current={isActive ? 'page' : undefined}
                  className={`rt-nav-tab ${isActive ? 'rt-nav-tab-active' : ''}`}
                  onClick={() => selectWorkspace(item.workspace)}
                >
                  {tabLabel}
                </button>
              );
            })}
          </nav>

          <div className="rt-tab-actions">
            {activeWorkspace === 'RELEASES' && lots.length > 0 && blast && (
              <>
                <button
                  type="button"
                  className="rt-btn rt-btn-primary rt-btn-compact"
                  disabled={busy}
                  onClick={() => {
                    setSbomModalError(null);
                    setShowSbomModal(true);
                  }}
                >
                  + Import SBOM
                </button>
                <button
                  type="button"
                  className="rt-btn rt-btn-compact"
                  disabled={busy}
                  onClick={() => {
                    setCreateModalError(null);
                    setShowCreateModal(true);
                  }}
                >
                  + Add release
                </button>
              </>
            )}
            {activeWorkspace === 'SECURITY' && (
              <button
                type="button"
                className="rt-btn rt-btn-compact"
                disabled={busy}
                onClick={() => {
                  setSbomModalError(null);
                  setShowSbomModal(true);
                }}
              >
                + Import SBOM
              </button>
            )}
          </div>
        </div>
      </header>

      <main className="rt-page">
        {pendingPolicyLeaveAction && (
          <div
            className="rt-banner rt-banner-warning"
            role="alertdialog"
            aria-label="Unsaved release gate policy changes"
          >
            <span>
              You have unsaved release gate policy edits. Discard changes and open{' '}
              <strong>{pendingPolicyLeaveAction.destinationLabel}</strong>?
            </span>
            <div className="rt-banner-actions">
              <button
                type="button"
                className="rt-btn rt-btn-compact"
                onClick={() => setPendingPolicyLeaveAction(null)}
              >
                Keep editing
              </button>
              <button
                type="button"
                className="rt-btn rt-btn-compact rt-btn-danger"
                onClick={() => {
                  const next = pendingPolicyLeaveAction.run;
                  setPolicyHasUnsavedChanges(false);
                  setPendingPolicyLeaveAction(null);
                  next();
                }}
              >
                Discard &amp; continue
              </button>
            </div>
          </div>
        )}

        {errorMsg && (
          <div className="rt-banner rt-banner-error" role="alert">
            {errorMsg}
          </div>
        )}
        {notice && (
          <div className="rt-banner rt-banner-dismissible" role="status">
            <span>{notice.text}</span>
            <div className="rt-banner-actions">
              {notice.actionLabel && notice.onAction && (
                <button
                  type="button"
                  className="rt-link-btn"
                  disabled={busy}
                  onClick={() => notice.onAction?.()}
                >
                  {notice.actionLabel}
                </button>
              )}
              {notice.linkUrl && (
                <button type="button" className="rt-link-btn" onClick={() => void openSafeUrl(notice.linkUrl)}>
                  {notice.linkLabel ?? 'Open in Atlassian'}
                </button>
              )}
              <button
                type="button"
                className="rt-banner-close"
                aria-label="Dismiss notification"
                onClick={() => setNotice(null)}
              >
                ×
              </button>
            </div>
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
            auditEvents={state.auditEvents}
            projectKey={state.projectKey}
            twg={state.twg}
            artifacts={state.dataset.artifacts}
            initialFilterText={findingsFilterText}
            severityFilter={findingSeverityFilter}
            onChangeSeverityFilter={setFindingSeverityFilter}
            focusedFindingId={focusedFindingId}
            onClearFocusedFinding={() => setFocusedFindingId(null)}
            busy={busy}
            loading={busy}
            onSaveVulnerabilityPolicy={handleSaveVulnerabilityPolicy}
            onUnsavedPolicyChange={setPolicyHasUnsavedChanges}
            onTriageFinding={handleTriageFinding}
            onFocusLot={(lotId) =>
              guardPolicyLeave('Releases', () => {
                setSelectedLotId(lotId);
                setSelectedNodeId(lotId);
                setSimulation(null);
                selectTab('GRAPH');
              })
            }
            onOpenFixOptions={(lotId) =>
              guardPolicyLeave('Fix options', () => {
                setSelectedLotId(lotId);
                setSelectedNodeId(lotId);
                setSimulation(null);
                selectTab('SIMULATOR');
              })
            }
            onOpenSbomImport={() => {
              setSbomModalError(null);
              setShowSbomModal(true);
            }}
            onOpenScanHistory={() =>
              guardPolicyLeave('Activity & setup', () => {
                openActivityTab('', 'SBOM_DOCUMENTS');
              })
            }
          />
        )}

        {activeWorkspace === 'ACTIVITY' && (
          <McpConsolePanel
            lots={lots}
            packageIdentities={state.packageIdentities}
            sbomDocuments={state.sbomDocuments ?? []}
            sbomComponents={state.sbomComponents ?? []}
            artifacts={state.dataset.artifacts}
            selectedLotId={selectedLotId}
            issueKey={state.issueKey}
            projectKey={state.projectKey}
            auditEvents={state.auditEvents}
            auditTotalCount={state.auditTotalCount}
            auditHasMore={state.auditHasMore}
            workflowGateStatus={state.workflowGateStatus}
            twg={state.twg}
            busy={busy}
            loading={busy}
            hasWorkspaceData={hasWorkspaceData}
            initialAuditFilter={auditFilterText}
            auditFilterToken={auditFilterToken}
            focusTarget={activityFocusTarget}
            focusTargetToken={activityFocusToken}
            onConsumeFocusTarget={() => setActivityFocusTarget(null)}
            onOpenSbomImport={() => {
              setSbomModalError(null);
              setShowSbomModal(true);
            }}
            onSeedDemo={handleSeedDemo}
            rovoAvailable={rovoAvailable}
            onAskRovo={() =>
              void rovo.open({
                type: 'forge',
                agentName: 'RecallTwin Release Agent',
                agentKey: 'recalltwin-capa-agent',
                prompt: `Trace dependency risk and recommend containment steps for ${currentLot?.lotCode ?? selectedLotId} (${currentLot?.partNumber ?? ''}).`,
              })
            }
          />
        )}

        {activeWorkspace === 'RELEASES' && (
          <div style={{ display: 'grid', gap: 16 }}>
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
              findingsTruncated={Boolean(
                state.findingsTruncated || state.releaseGateEvaluation?.findingsTruncated,
              )}
              vulnerabilityPolicy={state.vulnerabilityPolicy}
              vulnerabilityPolicyCorrupt={state.vulnerabilityPolicyCorrupt}
              vulnerabilityPolicyError={state.vulnerabilityPolicyError}
              auditEvents={state.auditEvents}
              twg={state.twg}
              blast={blast}
              telemetry={telemetry}
              delayDays={delayDays}
              scopePct={scopePct}
              simulation={simulation}
              simulationError={simulationError}
              comparisons={scenarioComparisons}
              busy={busy}
              loading={busy}
              searchInputRef={searchInputRef}
              healthFilter={releaseHealthFilter}
              onChangeHealthFilter={setReleaseHealthFilter}
              severityFilter={findingSeverityFilter}
              onChangeSeverityFilter={setFindingSeverityFilter}
              commandPaletteOpen={commandPaletteOpen}
              externalGraphTrigger={externalGraphTrigger}
              externalSimulatorTrigger={externalSimulatorTrigger}
              externalConfirmTaskTrigger={externalConfirmTaskTrigger}
              onConsumeExternalTriggers={() => {
                setExternalGraphTrigger(0);
                setExternalSimulatorTrigger(0);
                setExternalConfirmTaskTrigger(0);
              }}
              onSelectLot={(lotId) => {
                setSelectedLotId(lotId);
                setSelectedNodeId(lotId);
                setSimulation(null);
                setSimulationError(null);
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
                openActivityTab(lotFilter ?? '');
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
            {lots.length === 0 && (
              <div className="rt-card" style={{ maxWidth: 560, margin: '0 auto', width: '100%' }}>
                <div style={{ display: 'grid', gap: 12 }}>
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', flexWrap: 'wrap', gap: 12 }}>
                    <div style={{ minWidth: 220, flex: '1 1 260px' }}>
                      <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                        <h3 style={{ margin: 0, fontSize: 13.5, fontWeight: 600, color: 'var(--rt-ink)' }}>
                          Optional demo dataset
                        </h3>
                        <span className="rt-badge rt-badge-NEUTRAL">Example data only</span>
                      </div>
                      <p style={{ fontSize: 12, color: 'var(--rt-ink-muted)', margin: '4px 0 0' }}>
                        Load 4 sample packages, demo services, and sample dependencies in {state.projectKey ?? 'this project'} for exploration only (not real project inventory).
                      </p>
                    </div>
                    <div className="rt-actions" style={{ gap: 8 }}>
                      <button
                        type="button"
                        className="rt-btn rt-btn-compact"
                        disabled={busy}
                        onClick={() => {
                          setCreateModalError(null);
                          setShowCreateModal(true);
                        }}
                      >
                        + Add release
                      </button>
                      {!confirmEmptyDemo && (
                        <button
                          type="button"
                          className="rt-btn rt-btn-compact"
                          disabled={busy}
                          onClick={() => setConfirmEmptyDemo(true)}
                        >
                          Load Demo Dataset
                        </button>
                      )}
                    </div>
                  </div>
                  {confirmEmptyDemo && (
                    <div className="rt-confirm-box" role="region" aria-label="Confirm loading example dataset">
                      <span>
                        Load 4 sample packages and demo services into <strong>{state.projectKey ?? 'this project'}</strong> for sandbox exploration?
                      </span>
                      <div className="rt-actions">
                        <button
                          type="button"
                          className="rt-btn rt-btn-compact rt-btn-primary"
                          disabled={busy}
                          onClick={() => {
                            setConfirmEmptyDemo(false);
                            void handleSeedDemo(false);
                          }}
                        >
                          Confirm &amp; load demo data
                        </button>
                        <button
                          type="button"
                          className="rt-btn rt-btn-compact"
                          disabled={busy}
                          onClick={() => setConfirmEmptyDemo(false)}
                        >
                          Cancel
                        </button>
                      </div>
                    </div>
                  )}
                </div>
              </div>
            )}
          </div>
        )}

        <CommandPaletteModal
          open={commandPaletteOpen}
          items={commandPaletteItems}
          onClose={() => setCommandPaletteOpen(false)}
          onSelectItem={handleSelectPaletteItem}
        />
      </main>
    </div>
  );
};
