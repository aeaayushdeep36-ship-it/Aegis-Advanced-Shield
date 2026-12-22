import React, { useEffect, useState } from 'react';
import { invoke } from '@forge/bridge';
import {
  ShieldCheck,
  ShieldAlert,
  Lock,
  FileCheck,
  ExternalLink,
  RefreshCw,
  Download,
  Search,
  FlaskConical,
  ChevronDown,
  ChevronUp,
  TriangleAlert,
  Clock,
  CalendarClock,
  Activity,
  Network,
  Users,
  ClipboardList,
  KeyRound,
  Plus,
  X
} from 'lucide-react';
import StatusBadge from './StatusBadge';
import { downloadJsonFile } from '../lib/browser';
import { formatDateTime } from '../lib/format';
import {
  isSafeUrl,
  openAtlassianUrl,
  openJiraIssue,
  openConfluencePage
} from '../lib/urls';

/** Human labels for the four behavioural signals the engine can raise. */
const ANOMALY_SIGNAL_LABELS = {
  approver_burst: 'Approval burst',
  off_hours_approvals: 'Out-of-hours approvals',
  approver_tamper_rate: 'High tamper rate',
  issue_reseal_churn: 'Re-seal churn'
};

export default function GlobalDashboard({ context }) {
  const [loading, setLoading] = useState(true);
  const [metrics, setMetrics] = useState(null);
  const [seeding, setSeeding] = useState(false);
  const [seedResult, setSeedResult] = useState(null);
  const [showSandbox, setShowSandbox] = useState(false);
  const [searchQuery, setSearchQuery] = useState('');
  const [exporting, setExporting] = useState(false);
  const [exportError, setExportError] = useState(null);
  // Control-plane panels: freeze policy editor, behavioural observations,
  // register-integrity checkpoint. Each keeps its own error state so one
  // failing surface never blanks the others.
  const [freeze, setFreeze] = useState(null);
  const [freezeWindows, setFreezeWindows] = useState([]);
  const [freezeDraft, setFreezeDraft] = useState({ start: '', end: '', label: '' });
  const [savingFreeze, setSavingFreeze] = useState(false);
  const [anomalies, setAnomalies] = useState(null);
  const [merkle, setMerkle] = useState(null);
  const [pinning, setPinning] = useState(false);
  // C-tier control planes: N-eye quorum policy (C1), JSM requester
  // independence policy (C4) and the seal signing keyring (C3).
  const [quorumPolicy, setQuorumPolicy] = useState(null);
  const [quorumDraft, setQuorumDraft] = useState('');
  const [savingQuorum, setSavingQuorum] = useState(false);
  const [jsmPolicy, setJsmPolicy] = useState(null);
  const [jsmTypes, setJsmTypes] = useState([]);
  const [jsmDraft, setJsmDraft] = useState('');
  const [savingJsm, setSavingJsm] = useState(false);
  const [keyring, setKeyring] = useState(null);
  const [rotatingKey, setRotatingKey] = useState(false);
  const [confirmRotation, setConfirmRotation] = useState(false);
  const [keyMessage, setKeyMessage] = useState(null);

  const siteOrigin = (context?.siteUrl && !context.siteUrl.includes('api.atlassian.com'))
    ? context.siteUrl.replace(/\/+$/, '')
    : '';

  const loadMetrics = async () => {
    setLoading(true);
    try {
      const data = await invoke('getAuditMetrics');
      setMetrics(data);
      if ((data?.sealedCount ?? 0) === 0) {
        setShowSandbox(true);
      }
    } catch (err) {
      console.error('Error loading audit metrics:', err);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadMetrics();
    loadControlPlane();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const loadControlPlane = async () => {
    try {
      const policy = await invoke('getFreezePolicy');
      setFreeze(policy);
      setFreezeWindows(Array.isArray(policy?.windows) ? policy.windows : []);
    } catch (err) {
      setFreeze({ windows: [], errors: [err?.message || 'unknown error'], status: 'ERROR' });
    }
    try {
      setAnomalies(await invoke('getApprovalAnomalies'));
    } catch (err) {
      setAnomalies({ anomalies: [], populationCount: 0, interpretation: 'OBSERVATION', status: 'ERROR' });
    }
    try {
      setMerkle(await invoke('getMerkleCheckpoint'));
    } catch (err) {
      setMerkle({ status: 'ERROR', error: err?.message, checkpoint: null, freshRoot: null, freshLeafCount: 0, matchesStored: false });
    }
    // ---- C-tier control planes ----
    try {
      const policy = await invoke('getQuorumPolicy');
      setQuorumPolicy(policy);
      setQuorumDraft(policy?.configured ? String(policy.requiredApprovers) : '');
    } catch (err) {
      setQuorumPolicy({ configured: false, requiredApprovers: null, errors: [err?.message || 'unknown error'], status: 'ERROR' });
    }
    try {
      const policy = await invoke('getJsmPolicy');
      setJsmPolicy(policy);
      setJsmTypes(Array.isArray(policy?.requestIssueTypes) ? policy.requestIssueTypes : []);
    } catch (err) {
      setJsmPolicy({ requestIssueTypes: [], errors: [err?.message || 'unknown error'], status: 'ERROR' });
    }
    try {
      setKeyring(await invoke('getSigningKeyStatus'));
    } catch (err) {
      setKeyring({ status: 'ERROR', activeKeyId: null, keyCount: 0, keys: [], error: err?.message });
    }
  };

  // ---- C1: quorum policy handlers ----
  const handleSaveQuorum = async () => {
    const n = Number(quorumDraft);
    if (!Number.isInteger(n) || n < 1) return;
    setSavingQuorum(true);
    try {
      const res = await invoke('saveQuorumPolicy', { requiredApprovers: n });
      if (res?.status === 'OK') {
        setQuorumPolicy(await invoke('getQuorumPolicy'));
      } else {
        setQuorumPolicy((prev) => ({ ...(prev || {}), status: 'ERROR', errors: res?.errors || ['save failed'] }));
      }
    } catch (err) {
      setQuorumPolicy((prev) => ({ ...(prev || {}), status: 'ERROR', errors: [err?.message || 'unknown error'] }));
    } finally {
      setSavingQuorum(false);
    }
  };

  const handleClearQuorum = async () => {
    setSavingQuorum(true);
    try {
      const res = await invoke('saveQuorumPolicy', { requiredApprovers: null });
      if (res?.status === 'OK') {
        setQuorumPolicy(await invoke('getQuorumPolicy'));
        setQuorumDraft('');
      }
    } catch (err) {
      console.error('Failed to clear quorum policy:', err?.message);
    } finally {
      setSavingQuorum(false);
    }
  };

  // ---- C4: JSM requester-independence policy handlers ----
  const handleAddJsmType = () => {
    const name = jsmDraft.trim();
    if (!name) return;
    if (jsmTypes.some(t => t.toLowerCase() === name.toLowerCase())) {
      setJsmDraft('');
      return;
    }
    setJsmTypes((prev) => [...prev, name]);
    setJsmDraft('');
  };

  const handleSaveJsm = async () => {
    setSavingJsm(true);
    try {
      const res = await invoke('saveJsmPolicy', { requestIssueTypes: jsmTypes });
      if (res?.status === 'OK') {
        setJsmPolicy(await invoke('getJsmPolicy'));
        setJsmTypes(Array.isArray(res.requestIssueTypes) ? res.requestIssueTypes : []);
      } else {
        setJsmPolicy((prev) => ({ ...(prev || {}), status: 'ERROR', errors: res?.errors || ['save failed'] }));
      }
    } catch (err) {
      setJsmPolicy((prev) => ({ ...(prev || {}), status: 'ERROR', errors: [err?.message || 'unknown error'] }));
    } finally {
      setSavingJsm(false);
    }
  };

  // ---- C3: signing key rotation (two-step confirmation inline — a
  // window.confirm dialog is not reliable inside the Forge iframe) ----
  const handleRotateKey = async () => {
    setRotatingKey(true);
    setKeyMessage(null);
    try {
      const res = await invoke('rotateSigningKey');
      if (res?.status === 'OK') {
        setKeyMessage({ type: 'success', text: res.message || 'Signing key rotated.' });
        setKeyring(await invoke('getSigningKeyStatus'));
      } else {
        setKeyMessage({ type: 'error', text: res?.error || 'The signing key could not be rotated.' });
      }
    } catch (err) {
      setKeyMessage({ type: 'error', text: err?.message || 'The signing key rotation failed.' });
    } finally {
      setRotatingKey(false);
      setConfirmRotation(false);
    }
  };

  const handleAddFreezeWindow = () => {
    if (!freezeDraft.start || !freezeDraft.end) return;
    const start = new Date(freezeDraft.start);
    const end = new Date(freezeDraft.end);
    if (!Number.isFinite(start.getTime()) || !Number.isFinite(end.getTime()) || start >= end) return;
    setFreezeWindows((prev) => [
      ...prev,
      { start: start.toISOString(), end: end.toISOString(), label: freezeDraft.label.trim() || null }
    ]);
    setFreezeDraft({ start: '', end: '', label: '' });
  };

  const handleSaveFreeze = async () => {
    setSavingFreeze(true);
    try {
      const res = await invoke('saveFreezePolicy', { windows: freezeWindows });
      if (res?.status === 'OK') {
        setFreeze({ windows: res.windows, errors: [], status: 'OK' });
        setFreezeWindows(res.windows);
      } else {
        setFreeze((prev) => ({ ...(prev || {}), status: 'ERROR', errors: res?.errors || ['save failed'] }));
      }
    } catch (err) {
      setFreeze((prev) => ({ ...(prev || {}), status: 'ERROR', errors: [err?.message || 'unknown error'] }));
    } finally {
      setSavingFreeze(false);
    }
  };

  const handlePinMerkle = async () => {
    setPinning(true);
    try {
      await invoke('getMerkleCheckpoint', { pin: true });
      setMerkle(await invoke('getMerkleCheckpoint'));
    } catch (err) {
      console.error('Failed to pin Merkle checkpoint:', err?.message);
    } finally {
      setPinning(false);
    }
  };

  const openIssueUrl = (issueKey, explicitUrl = null) => {
    // URLs are validated before navigation — a resolver-supplied value must
    // never be handed to the router unchecked.
    if (explicitUrl && isSafeUrl(explicitUrl)) {
      openAtlassianUrl(explicitUrl);
      return;
    }
    if (siteOrigin) {
      openAtlassianUrl(`${siteOrigin}/browse/${issueKey}`);
      return;
    }
    openJiraIssue(issueKey);
  };

  const openPageUrl = (pageId, explicitUrl = null) => {
    if (explicitUrl && isSafeUrl(explicitUrl) && !explicitUrl.match(/\/pages\/\d+$/)) {
      openAtlassianUrl(explicitUrl);
      return;
    }
    if (siteOrigin) {
      openAtlassianUrl(`${siteOrigin}/wiki/pages/viewpage.action?pageId=${pageId}`);
      return;
    }
    openConfluencePage(pageId);
  };

  const handleSeedDemo = async () => {
    setSeeding(true);
    setSeedResult(null);
    try {
      const result = await invoke('seedDemoScenario', { siteUrl: siteOrigin || null });
      setSeedResult(result);
      await loadMetrics();
    } catch (err) {
      setSeedResult({ success: false, message: err?.message });
    } finally {
      setSeeding(false);
    }
  };

  const handleResetSandbox = async () => {
    setSeeding(true);
    setSeedResult(null);
    try {
      const result = await invoke('resetDemoAndLegacySeals');
      setSeedResult(result);
      await loadMetrics();
    } catch (err) {
      setSeedResult({ success: false, message: err?.message });
    } finally {
      setSeeding(false);
    }
  };

  const handleExportJson = async () => {
    setExporting(true);
    setExportError(null);
    try {
      const res = await invoke('getSoxLedgerExport', { siteUrl: siteOrigin || null });

      // A ledger is compliance EVIDENCE. When the backend cannot produce the
      // real document, the previous implementation fabricated a plausible
      // substitute — including a 100% integrity pass rate for an empty
      // population. A hand-made audit document is indistinguishable from a
      // real one once it leaves the browser, so a failure here must be an
      // explicit failure, never a substitute file.
      if (!res?.success || !res?.data) {
        setExportError(
          res?.error
            ? `The audit ledger could not be generated: ${res.error}`
            : 'The audit ledger could not be generated. No ledger was downloaded.'
        );
        return;
      }

      downloadJsonFile(
        `aegis-sox404-compliance-ledger-${new Date().toISOString().slice(0, 10)}.json`,
        JSON.stringify(res.data, null, 2)
      );
    } catch (err) {
      console.error('Failed to export SOX ledger:', err);
      setExportError(`The audit ledger could not be generated: ${err?.message || 'unknown error'}. No ledger was downloaded.`);
    } finally {
      setExporting(false);
    }
  };

  if (loading) {
    return (
      <div className="min-h-screen bg-slate-50 flex flex-col items-center justify-center text-slate-500">
        <RefreshCw className="w-7 h-7 animate-spin text-slate-400 mb-2" />
        <span className="text-sm font-medium">Loading Aegis Shield Compliance Vault...</span>
      </div>
    );
  }

  const sealedCount = metrics?.sealedCount ?? 0;
  const tamperCount = metrics?.violatedCount ?? 0;

  // `integrityPassRate` is null when there is no audited population. A 100%
  // pass rate over zero samples is a false assurance claim, so the UI shows
  // "not measurable" instead of defaulting the null away.
  const passRate = metrics?.integrityPassRate ?? null;
  const hasPassRate = typeof passRate === 'number' && Number.isFinite(passRate);
  const populationCapped = metrics?.populationCapped === true;
  // The register's live, non-demo population. When it is larger than the
  // figures above, the banner says how many records were not reached
  // rather than implying the whole register was counted.
  const registerPopulation = metrics?.registerPopulation ?? null;
  // Demo records are kept out of the audited population. The count is
  // disclosed so a reader can see that some seals exist but were excluded,
  // rather than wondering where they went.
  const demoExcluded = metrics?.demoExcluded ?? 0;
  const chainValid = metrics?.chainValid !== false;
  const chainBrokenAt = metrics?.chainBrokenAt ?? null;
  const chainReason = metrics?.chainReason ?? null;
  // A chain that could NOT BE CHECKED is not a broken chain. When a seal
  // record could not be read because the store failed, showing the
  // integrity-failure banner would present an outage as evidence that
  // records were altered.
  const chainIndeterminate = metrics?.chainIndeterminate === true;
  // Indexed records that could not be read, and records that were readable
  // but structurally corrupt. Neither is in the counts below, so the
  // figures are a lower bound whenever these are non-zero.
  const unreadableCount = metrics?.unreadableCount ?? 0;
  const corruptCount = metrics?.corruptCount ?? 0;
  const recentSeals = metrics?.recentSeals || [];

  // ---- Control-plane derived values ----
  // The sweep record rides on the metrics payload; null means it has never
  // run and the panel says so instead of inventing a last-run time.
  const sweep = metrics?.sweep ?? null;
  // The ACTIVE badge reflects the SAVED policy, never the unsaved draft:
  // showing a draft window as live would misrepresent what blocks transitions.
  const nowMs = Date.now();
  const activeFreeze = (freeze?.windows || []).find((w) => {
    const start = new Date(w.start).getTime();
    const end = new Date(w.end).getTime();
    return Number.isFinite(start) && Number.isFinite(end) && start <= nowMs && nowMs < end;
  }) || null;

  const filteredSeals = recentSeals.filter(s =>
    (s.issueKey || '').toLowerCase().includes(searchQuery.toLowerCase()) ||
    (s.summary || '').toLowerCase().includes(searchQuery.toLowerCase()) ||
    (s.status || '').toLowerCase().includes(searchQuery.toLowerCase()) ||
    (s.sealedByName || s.sealedBy || '').toLowerCase().includes(searchQuery.toLowerCase())
  );

  return (
    <div className="min-h-screen bg-slate-50 text-slate-900 font-sans p-6 max-w-6xl mx-auto space-y-6">
      {/* Header */}
      <div className="flex flex-col md:flex-row md:items-center justify-between pb-4 border-b border-slate-200 gap-4">
        <div className="flex items-center gap-3">
          <img
            src="./aegis-logo.jpg"
            alt="Aegis Shield Logo"
            className="w-11 h-11 rounded-lg object-cover shadow-sm border border-slate-200 shrink-0"
          />
          <div>
            <h1 className="text-lg font-bold text-slate-900 tracking-tight flex items-center gap-2 flex-wrap">
              <span>Aegis Shield — Global Compliance Vault</span>
              <span className="px-2 py-0.5 rounded bg-violet-100 text-violet-900 border border-violet-300 text-[10px] font-bold uppercase tracking-wider">
                Advanced
              </span>
            </h1>
            <p className="text-xs text-slate-500">
              Cross-product Segregation of Duties · Cryptographic Release Ledger · N-Eye Quorum · Signed Records
            </p>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={() => setShowSandbox(prev => !prev)}
            className="px-3 py-1.5 bg-white border border-slate-200 rounded-md text-xs font-medium text-slate-700 hover:bg-slate-50 transition shadow-sm flex items-center gap-1.5"
          >
            <FlaskConical className="w-3.5 h-3.5 text-slate-500" />
            Sandbox Demo
            {showSandbox ? <ChevronUp className="w-3.5 h-3.5 text-slate-400" /> : <ChevronDown className="w-3.5 h-3.5 text-slate-400" />}
          </button>
          <button
            type="button"
            onClick={loadMetrics}
            className="px-3 py-1.5 bg-white border border-slate-200 rounded-md text-xs font-medium text-slate-700 hover:bg-slate-50 transition shadow-sm flex items-center gap-1.5"
          >
            <RefreshCw className="w-3.5 h-3.5 text-slate-500" />
            Refresh
          </button>
          <button
            type="button"
            disabled={exporting}
            onClick={handleExportJson}
            className="px-3 py-1.5 bg-violet-900 hover:bg-violet-800 text-white rounded-md text-xs font-semibold transition shadow-sm flex items-center gap-1.5 disabled:opacity-50"
          >
            <Download className={`w-3.5 h-3.5 ${exporting ? 'animate-bounce' : ''}`} />
            {exporting ? 'Generating Ledger...' : 'Export SOX 404 Ledger (JSON)'}
          </button>
        </div>
      </div>

      {/* Export failure — an audit document must never be silently replaced
          by a fabricated substitute. */}
      {exportError && (
        <div
          role="alert"
          className="rounded-lg border border-rose-200 bg-rose-50 px-4 py-3 text-xs text-rose-900 flex items-start gap-2"
        >
          <TriangleAlert className="w-4 h-4 shrink-0 mt-px" aria-hidden="true" />
          <span>{exportError}</span>
        </div>
      )}

      {/* Population cap disclosure — the figures above cover only the part
          of the register this view could enumerate, so they are a lower
          bound. Two different things can cause it, and the banner names
          the one that actually happened. */}
      {populationCapped && (
        <div
          role="status"
          className="rounded-lg border border-amber-200 bg-amber-50 px-4 py-3 text-xs text-amber-900 flex items-start gap-2"
        >
          <TriangleAlert className="w-4 h-4 shrink-0 mt-px" aria-hidden="true" />
          <span>
            {typeof registerPopulation === 'number' && registerPopulation > sealedCount ? (
              <>
                These figures cover {sealedCount} of the {registerPopulation} live, non-demo seal records in the
                register. The remaining records were not enumerated in this view, so the figures above are a lower
                bound rather than a complete census.
              </>
            ) : (
              <>
                The seal register has reached its index limit. These figures cover the indexed population only —
                seals created earlier than that limit are not included.
              </>
            )}
          </span>
        </div>
      )}

      {/* Audit register integrity — a broken hash chain means a seal record
          was altered or removed after it was written. */}
      {!chainValid && !chainIndeterminate && (
        <div
          role="alert"
          className="rounded-lg border border-rose-300 bg-rose-50 px-4 py-3 text-xs text-rose-900 flex items-start gap-2"
        >
          <TriangleAlert className="w-4 h-4 shrink-0 mt-px" aria-hidden="true" />
          <span>
            <span className="font-semibold">Audit register integrity failure.</span>{' '}
            The hash chain over the seal register did not verify
            {chainBrokenAt !== null ? ` (broken at position ${chainBrokenAt})` : ''}.
            One or more seal records were altered or removed after they were written.
            {chainReason ? ` Verifier: ${chainReason}.` : ''}
            The figures below cannot be relied upon until the register is restored.
          </span>
        </div>
      )}

      {/* The register could not be CHECKED — a record could not be read.
          This is a coverage gap, not an allegation of alteration. It is
          shown in a different colour and with different words on purpose:
          an unavailable store is not evidence that records were changed. */}
      {chainIndeterminate && (
        <div
          role="status"
          className="rounded-lg border border-amber-300 bg-amber-50 px-4 py-3 text-xs text-amber-900 flex items-start gap-2"
        >
          <TriangleAlert className="w-4 h-4 shrink-0 mt-px" aria-hidden="true" />
          <span>
            <span className="font-semibold">Audit register not verified.</span>{' '}
            The hash chain over the seal register could not be checked because one or more
            seal records could not be read from storage. No alteration is alleged, and the
            integrity of the register is not established.
            {chainReason ? ` Verifier: ${chainReason}.` : ''}
            The figures below are incomplete until the register can be read.
          </span>
        </div>
      )}

      {/* Records that could not be read, or that were readable but
          structurally corrupt. They are not in the figures below, so
          those figures are a lower bound — say so rather than let a
          shortfall pass as a complete census. */}
      {(unreadableCount > 0 || corruptCount > 0) && (
        <div
          role="status"
          className="rounded-lg border border-amber-300 bg-amber-50 px-4 py-3 text-xs text-amber-900 flex items-start gap-2"
        >
          <TriangleAlert className="w-4 h-4 shrink-0 mt-px" aria-hidden="true" />
          <span>
            <span className="font-semibold">Incomplete population.</span>{' '}
            {unreadableCount > 0 && `${unreadableCount} indexed record${unreadableCount === 1 ? '' : 's'} could not be read from storage.`}
            {unreadableCount > 0 && corruptCount > 0 && ' '}
            {corruptCount > 0 && `${corruptCount} indexed record${corruptCount === 1 ? '' : 's'} were readable but structurally corrupt.`}
            {' '}Neither is included in the figures below, so those figures are a lower bound, not a complete census.
          </span>
        </div>
      )}

      {/* Demo exclusion disclosure — demo seals are visible in the table
          below but are not counted as assurance. */}
      {demoExcluded > 0 && (
        <div
          role="status"
          className="rounded-lg border border-indigo-200 bg-indigo-50 px-4 py-3 text-xs text-indigo-900 flex items-start gap-2"
        >
          <FlaskConical className="w-4 h-4 shrink-0 mt-px" aria-hidden="true" />
          <span>
            <span className="font-semibold">{demoExcluded} sandbox demo seal{demoExcluded === 1 ? '' : 's'} excluded.</span>{' '}
            Demo content demonstrates that the control functions; it is not a record that a production
            change was controlled, so it is not counted in the audited population.
          </span>
        </div>
      )}

      {/* 4 Formal KPI Cards */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        <div className="bg-white border border-slate-200 rounded-lg p-4 shadow-sm">
          <div className="flex items-center justify-between text-xs text-slate-500 mb-1">
            <span className="font-medium">Total Sealed Releases</span>
            <Lock className="w-4 h-4 text-slate-400" />
          </div>
          <div className="text-2xl font-bold text-slate-900 font-mono tracking-tight">{sealedCount}</div>
          <div className="text-[11px] text-slate-400 mt-1">
            <span className="text-emerald-600 font-medium">RFC 8785-subset digest</span> • Active surveillance
          </div>
        </div>

        <div className="bg-white border border-slate-200 rounded-lg p-4 shadow-sm">
          <div className="flex items-center justify-between text-xs text-slate-500 mb-1">
            <span className="font-medium">Integrity Pass Rate</span>
            <ShieldCheck className="w-4 h-4 text-emerald-500" />
          </div>
          <div className="text-2xl font-bold text-slate-900 font-mono tracking-tight">
            {hasPassRate ? `${passRate}%` : '—'}
          </div>
          <div className="text-[11px] text-slate-400 mt-1">
            {hasPassRate ? (
              <span className="text-emerald-600 font-medium">Live hash check</span>
            ) : (
              <span className="text-slate-500 font-medium">Not measurable — no audited population</span>
            )}
          </div>
        </div>

        <div className="bg-white border border-slate-200 rounded-lg p-4 shadow-sm">
          <div className="flex items-center justify-between text-xs text-slate-500 mb-1">
            <span className="font-medium">Active Tamper Alerts</span>
            <ShieldAlert className={`w-4 h-4 ${tamperCount > 0 ? 'text-rose-600' : 'text-slate-400'}`} />
          </div>
          <div className={`text-2xl font-bold font-mono tracking-tight ${tamperCount > 0 ? 'text-rose-600' : 'text-slate-900'}`}>
            {tamperCount}
          </div>
          <div className="text-[11px] text-slate-400 mt-1">
            {tamperCount > 0 ? (
              <span className="text-rose-600 font-semibold">Immediate remediation required</span>
            ) : sealedCount > 0 ? (
              <span className="text-emerald-600 font-medium">No drift detected in the audited population</span>
            ) : (
              <span className="text-slate-500 font-medium">No seals under surveillance yet</span>
            )}
          </div>
        </div>

        <div className="bg-white border border-slate-200 rounded-lg p-4 shadow-sm">
          <div className="flex items-center justify-between text-xs text-slate-500 mb-1">
            <span className="font-medium">Dual-Control Gate</span>
            <FileCheck className="w-4 h-4 text-indigo-500" />
          </div>
          <div className="text-2xl font-bold text-slate-900 font-mono tracking-tight">
            {sealedCount > 0 ? 'Active' : 'Standby'}
          </div>
          <div className="text-[11px] text-slate-400 mt-1">
            <span className="text-slate-600 font-medium">SOX 404 / DORA Art 9</span> •{' '}
            {sealedCount > 0
              ? 'Every seal was created through an independent-approver check'
              : 'Activates on the first seal'}
          </div>
        </div>
      </div>

      {/* ---- Control plane ----
          Four surfaces added with the Tier-A expansion. Each one states what
          it could NOT measure rather than defaulting to a reassuring zero. */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        {/* Scheduled verification sweep — the blind-spot closer */}
        <div className="bg-white border border-slate-200 rounded-lg p-4 shadow-sm space-y-2">
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-2">
              <Clock className="w-4 h-4 text-slate-500" />
              <h3 className="text-xs font-semibold text-slate-900 uppercase tracking-wider">
                Scheduled Verification Sweep
              </h3>
            </div>
            <span className="text-[10px] font-mono text-slate-400">hourly · round-robin</span>
          </div>
          {!sweep ? (
            <p className="text-xs text-slate-500 leading-relaxed">
              The hourly sweep has not run yet in this environment. It re-verifies a bounded batch of sealed
              issues per run and voids any seal whose live state no longer matches — the safety net for changes
              the event-driven watcher was never told about.
            </p>
          ) : (
            <div className="space-y-1.5">
              <div className="text-xs text-slate-600">
                Last run: <span className="font-mono">{formatDateTime(sweep.lastRunAt)}</span>
              </div>
              <div className="flex flex-wrap gap-3 text-[11px] font-mono">
                <span className="text-emerald-700">verified {sweep.verified ?? 0}</span>
                <span className="text-amber-700">indeterminate {sweep.indeterminate ?? 0}</span>
                <span className="text-rose-700">voided {sweep.tampered ?? 0}</span>
                <span className="text-slate-500">failed {sweep.failed ?? 0}</span>
                <span className="text-slate-400">population {sweep.population ?? 0}</span>
              </div>
              <p className="text-[11px] text-slate-400 leading-relaxed">
                Counters describe what the last run DID over its batch; the rest of the register is due on later
                runs. An indeterminate entry is a coverage gap, not a finding.
              </p>
            </div>
          )}
        </div>

        {/* Register integrity checkpoint — the Merkle root */}
        <div className="bg-white border border-slate-200 rounded-lg p-4 shadow-sm space-y-2">
          <div className="flex items-center justify-between gap-2">
            <div className="flex items-center gap-2 min-w-0">
              <Network className="w-4 h-4 text-slate-500 shrink-0" />
              <h3 className="text-xs font-semibold text-slate-900 uppercase tracking-wider">
                Register Integrity Checkpoint
              </h3>
            </div>
            <button
              type="button"
              disabled={pinning || !merkle?.freshRoot}
              onClick={handlePinMerkle}
              className="px-2.5 py-1 bg-white border border-slate-200 rounded-md text-[10px] font-medium text-slate-700 hover:bg-slate-50 transition shadow-sm disabled:opacity-50 whitespace-nowrap"
            >
              {pinning ? 'Pinning...' : 'Pin current root'}
            </button>
          </div>
          {merkle?.status === 'ERROR' ? (
            <p className="text-xs text-rose-700 leading-relaxed">
              The checkpoint could not be computed ({merkle?.error}). This is an availability failure, not a
              finding about the register.
            </p>
          ) : !merkle?.freshRoot ? (
            <p className="text-xs text-slate-500 leading-relaxed">
              The register holds no chained seal records, so no root is reported.
            </p>
          ) : (
            <>
              <div className="text-[10px] font-mono text-slate-600 break-all">{merkle.freshRoot}</div>
              <div className="text-[11px] font-mono text-slate-500">
                leaves {merkle.freshLeafCount} ·{' '}
                {merkle.checkpoint ? (
                  merkle.matchesStored ? (
                    <span className="text-emerald-700">matches pinned checkpoint</span>
                  ) : (
                    <span className="text-amber-700">register changed since pin</span>
                  )
                ) : (
                  <span className="text-slate-500">never pinned</span>
                )}
              </div>
              <p className="text-[11px] text-slate-400 leading-relaxed">
                The root covers the chained leaves of the retained register window only. It is a digest for
                comparison, not a signature: recompute it from the register and compare.
              </p>
            </>
          )}
        </div>
      </div>

      {/* Change freeze windows — policy editor */}
      <div className="bg-white border border-slate-200 rounded-lg p-4 shadow-sm space-y-3">
        <div className="flex items-center justify-between">
          <div className="flex items-center gap-2">
            <CalendarClock className="w-4 h-4 text-slate-500" />
            <h3 className="text-xs font-semibold text-slate-900 uppercase tracking-wider">
              Change Freeze Windows
            </h3>
          </div>
          {activeFreeze && (
            <span className="px-2 py-0.5 rounded bg-rose-50 border border-rose-200 text-[10px] font-semibold text-rose-800 uppercase tracking-wide">
              Active now
            </span>
          )}
        </div>

        {freeze?.status === 'CORRUPT' && (
          <div
            role="status"
            className="rounded-md border border-amber-200 bg-amber-50 px-3 py-2 text-[11px] text-amber-900"
          >
            <span className="font-semibold">Stored freeze policy is corrupt.</span>{' '}
            {(freeze.errors || []).join(' ')} Transitions stay blocked until an administrator repairs it —
            a control that cannot read its own policy does not wave changes through.
          </div>
        )}
        {freeze?.status === 'ERROR' && (
          <div
            role="status"
            className="rounded-md border border-rose-200 bg-rose-50 px-3 py-2 text-[11px] text-rose-900"
          >
            {(freeze.errors || []).join(' ')}
          </div>
        )}

        {freezeWindows.length === 0 ? (
          <p className="text-xs text-slate-500">No freeze windows configured. Transitions are never blocked by policy.</p>
        ) : (
          <ul className="divide-y divide-slate-100">
            {freezeWindows.map((w, i) => (
              <li key={`${w.start}-${i}`} className="py-1.5 flex items-center justify-between gap-3">
                <div className="min-w-0">
                  <div className="text-xs text-slate-700 font-medium">
                    {w.label || '(unlabelled window)'}
                  </div>
                  <div className="text-[10px] font-mono text-slate-400">
                    {formatDateTime(w.start)} → {formatDateTime(w.end)}
                  </div>
                </div>
                <button
                  type="button"
                  onClick={() => setFreezeWindows((prev) => prev.filter((_, idx) => idx !== i))}
                  className="px-2 py-0.5 text-[10px] font-medium text-rose-700 border border-rose-200 rounded hover:bg-rose-50 transition whitespace-nowrap"
                >
                  Remove
                </button>
              </li>
            ))}
          </ul>
        )}

        <div className="flex flex-col sm:flex-row gap-2 sm:items-end pt-1 border-t border-slate-100">
          <label className="flex-1 text-[10px] text-slate-500 font-medium space-y-1">
            <span>Start</span>
            <input
              type="datetime-local"
              value={freezeDraft.start}
              onChange={(e) => setFreezeDraft((d) => ({ ...d, start: e.target.value }))}
              className="w-full px-2 py-1 text-xs bg-white border border-slate-200 rounded-md focus:outline-none focus:ring-1 focus:ring-slate-400"
            />
          </label>
          <label className="flex-1 text-[10px] text-slate-500 font-medium space-y-1">
            <span>End (exclusive)</span>
            <input
              type="datetime-local"
              value={freezeDraft.end}
              onChange={(e) => setFreezeDraft((d) => ({ ...d, end: e.target.value }))}
              className="w-full px-2 py-1 text-xs bg-white border border-slate-200 rounded-md focus:outline-none focus:ring-1 focus:ring-slate-400"
            />
          </label>
          <label className="flex-1 text-[10px] text-slate-500 font-medium space-y-1">
            <span>Label (optional)</span>
            <input
              type="text"
              value={freezeDraft.label}
              onChange={(e) => setFreezeDraft((d) => ({ ...d, label: e.target.value }))}
              placeholder="Month-end close"
              className="w-full px-2 py-1 text-xs bg-white border border-slate-200 rounded-md focus:outline-none focus:ring-1 focus:ring-slate-400"
            />
          </label>
          <button
            type="button"
            onClick={handleAddFreezeWindow}
            className="px-3 py-1.5 bg-white border border-slate-200 rounded-md text-[11px] font-medium text-slate-700 hover:bg-slate-50 transition shadow-sm whitespace-nowrap"
          >
            Add window
          </button>
          <button
            type="button"
            disabled={savingFreeze}
            onClick={handleSaveFreeze}
            className="px-3 py-1.5 bg-slate-900 hover:bg-slate-800 text-white rounded-md text-[11px] font-semibold transition shadow-sm disabled:opacity-50 whitespace-nowrap"
          >
            {savingFreeze ? 'Saving...' : 'Save policy'}
          </button>
        </div>
        <p className="text-[11px] text-slate-400 leading-relaxed">
          Windows are half-open: a transition is blocked from <span className="font-mono">start</span> up to
          (not including) <span className="font-mono">end</span>, in your local time. While any window is
          active the workflow validator blocks transitions tenant-wide — a policy block, not a compliance
          finding.
        </p>
      </div>

      {/* ---- C-tier policy control planes ----
          N-eye quorum (C1) and JSM requester independence (C4). Both
          follow the freeze-policy discipline: a corrupt record is shown
          as corrupt and blocks the control, never silently defaulted. */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        {/* N-Eye Quorum Policy (C1) */}
        <div className="bg-white border border-slate-200 rounded-lg p-4 shadow-sm space-y-2.5">
          <div className="flex items-center justify-between gap-2">
            <div className="flex items-center gap-2 min-w-0">
              <Users className="w-4 h-4 text-slate-500 shrink-0" />
              <h3 className="text-xs font-semibold text-slate-900 uppercase tracking-wider">
                N-Eye Quorum Policy
              </h3>
            </div>
            {quorumPolicy?.status === 'CORRUPT' ? (
              <span className="px-2 py-0.5 rounded bg-amber-50 border border-amber-200 text-[10px] font-semibold text-amber-900 uppercase tracking-wide whitespace-nowrap">
                Corrupt record
              </span>
            ) : quorumPolicy?.configured ? (
              <span className="px-2 py-0.5 rounded bg-violet-50 border border-violet-200 text-[10px] font-semibold text-violet-800 uppercase tracking-wide whitespace-nowrap">
                {quorumPolicy.requiredApprovers} approver{quorumPolicy.requiredApprovers === 1 ? '' : 's'} required
              </span>
            ) : (
              <span className="px-2 py-0.5 rounded bg-slate-100 border border-slate-200 text-[10px] font-semibold text-slate-600 uppercase tracking-wide whitespace-nowrap">
                Legacy model
              </span>
            )}
          </div>

          {quorumPolicy?.status === 'CORRUPT' && (
            <div role="status" className="rounded-md border border-amber-200 bg-amber-50 px-3 py-2 text-[11px] text-amber-900">
              <span className="font-semibold">Stored quorum policy is corrupt.</span>{' '}
              {(quorumPolicy.errors || []).join(' ')} Sealing stays blocked until an administrator
              repairs it — a control does not evaluate against a policy it cannot understand.
            </div>
          )}
          {quorumPolicy?.status === 'ERROR' && (
            <div role="status" className="rounded-md border border-rose-200 bg-rose-50 px-3 py-2 text-[11px] text-rose-900">
              {(quorumPolicy.errors || []).join(' ')}
            </div>
          )}

          <p className="text-xs text-slate-500 leading-relaxed">
            {quorumPolicy?.configured ? (
              <>
                Sealing an issue requires <strong>{quorumPolicy.requiredApprovers}</strong> distinct
                independent approvers to have recorded approval of the issue's current state, and the
                sealing actor must be one of them. Approvers are recorded from the issue panel; approvals
                go stale when the issue changes.
              </>
            ) : (
              <>
                No quorum is configured: the legacy single-independent-approver model is in force, and
                every seal discloses that quorum was not applied. This is a disclosed state, not a
                silent one.
              </>
            )}
          </p>

          <div className="flex flex-col sm:flex-row gap-2 sm:items-end pt-1 border-t border-slate-100">
            <label className="flex-1 text-[10px] text-slate-500 font-medium space-y-1">
              <span>Required independent approvers (1–10)</span>
              <input
                type="number"
                min="1"
                max="10"
                step="1"
                value={quorumDraft}
                onChange={(e) => setQuorumDraft(e.target.value)}
                placeholder="e.g. 2"
                className="w-full px-2 py-1 text-xs bg-white border border-slate-200 rounded-md focus:outline-none focus:ring-1 focus:ring-slate-400"
              />
            </label>
            <button
              type="button"
              disabled={savingQuorum || !Number.isInteger(Number(quorumDraft)) || Number(quorumDraft) < 1 || Number(quorumDraft) > 10}
              onClick={handleSaveQuorum}
              className="px-3 py-1.5 bg-violet-900 hover:bg-violet-800 text-white rounded-md text-[11px] font-semibold transition shadow-sm disabled:opacity-50 whitespace-nowrap"
            >
              {savingQuorum ? 'Saving...' : 'Save policy'}
            </button>
            <button
              type="button"
              disabled={savingQuorum || !quorumPolicy?.configured}
              onClick={handleClearQuorum}
              className="px-3 py-1.5 bg-white border border-slate-200 rounded-md text-[11px] font-medium text-slate-700 hover:bg-slate-50 transition shadow-sm disabled:opacity-50 whitespace-nowrap"
            >
              Clear (legacy model)
            </button>
          </div>
        </div>

        {/* JSM Requester Independence (C4) */}
        <div className="bg-white border border-slate-200 rounded-lg p-4 shadow-sm space-y-2.5">
          <div className="flex items-center justify-between gap-2">
            <div className="flex items-center gap-2 min-w-0">
              <ClipboardList className="w-4 h-4 text-slate-500 shrink-0" />
              <h3 className="text-xs font-semibold text-slate-900 uppercase tracking-wider">
                JSM Requester Independence
              </h3>
            </div>
            {jsmPolicy?.status === 'CORRUPT' ? (
              <span className="px-2 py-0.5 rounded bg-amber-50 border border-amber-200 text-[10px] font-semibold text-amber-900 uppercase tracking-wide whitespace-nowrap">
                Corrupt record
              </span>
            ) : (jsmTypes || []).length === 0 ? (
              <span className="px-2 py-0.5 rounded bg-slate-100 border border-slate-200 text-[10px] font-semibold text-slate-600 uppercase tracking-wide whitespace-nowrap">
                Gate disabled
              </span>
            ) : (
              <span className="px-2 py-0.5 rounded bg-violet-50 border border-violet-200 text-[10px] font-semibold text-violet-800 uppercase tracking-wide whitespace-nowrap">
                {jsmPolicy?.isDefault ? 'Default list' : 'Custom list'}
              </span>
            )}
          </div>

          {(jsmPolicy?.errors || []).length > 0 && jsmPolicy?.status !== 'OK' && (
            <div role="status" className="rounded-md border border-amber-200 bg-amber-50 px-3 py-2 text-[11px] text-amber-900">
              {(jsmPolicy.errors || []).join(' ')}
            </div>
          )}
          {jsmPolicy?.status === 'ERROR' && (
            <div role="status" className="rounded-md border border-rose-200 bg-rose-50 px-3 py-2 text-[11px] text-rose-900">
              {(jsmPolicy.errors || []).join(' ')}
            </div>
          )}

          <p className="text-xs text-slate-500 leading-relaxed">
            For issues of the listed types, the requester may not be the person who approves the seal
            (SOX 404). The requester is read from the issue's <span className="font-mono">reporter</span>{' '}
            field — the only participant identity readable under the app's declared scopes; an anonymous
            request fails closed as a coverage gap, never as a pass. An empty list explicitly disables
            the gate.
          </p>

          {jsmTypes.length > 0 && (
            <div className="flex flex-wrap gap-1.5">
              {jsmTypes.map((t) => (
                <span
                  key={t.toLowerCase()}
                  className="px-2 py-0.5 rounded bg-slate-50 border border-slate-200 text-[11px] font-medium text-slate-700 inline-flex items-center gap-1"
                >
                  {t}
                  <button
                    type="button"
                    onClick={() => setJsmTypes((prev) => prev.filter(x => x !== t))}
                    aria-label={`Remove ${t}`}
                    className="text-slate-400 hover:text-rose-600 transition"
                  >
                    <X className="w-3 h-3" aria-hidden="true" />
                  </button>
                </span>
              ))}
            </div>
          )}

          <div className="flex flex-col sm:flex-row gap-2 sm:items-end pt-1 border-t border-slate-100">
            <label className="flex-1 text-[10px] text-slate-500 font-medium space-y-1">
              <span>Add issue type name</span>
              <input
                type="text"
                value={jsmDraft}
                onChange={(e) => setJsmDraft(e.target.value)}
                onKeyDown={(e) => { if (e.key === 'Enter') { e.preventDefault(); handleAddJsmType(); } }}
                placeholder="e.g. Service Request"
                className="w-full px-2 py-1 text-xs bg-white border border-slate-200 rounded-md focus:outline-none focus:ring-1 focus:ring-slate-400"
              />
            </label>
            <button
              type="button"
              disabled={!jsmDraft.trim()}
              onClick={handleAddJsmType}
              className="px-3 py-1.5 bg-white border border-slate-200 rounded-md text-[11px] font-medium text-slate-700 hover:bg-slate-50 transition shadow-sm disabled:opacity-50 whitespace-nowrap inline-flex items-center gap-1"
            >
              <Plus className="w-3 h-3" aria-hidden="true" />
              Add
            </button>
            <button
              type="button"
              disabled={savingJsm}
              onClick={handleSaveJsm}
              className="px-3 py-1.5 bg-violet-900 hover:bg-violet-800 text-white rounded-md text-[11px] font-semibold transition shadow-sm disabled:opacity-50 whitespace-nowrap"
            >
              {savingJsm ? 'Saving...' : 'Save list'}
            </button>
          </div>
          {jsmPolicy?.isDefault && jsmTypes.length > 0 && (
            <p className="text-[11px] text-slate-400">
              This is the built-in default list — no administrator has configured it. Saving any change
              marks the list as custom.
            </p>
          )}
        </div>
      </div>

      {/* Seal Signing Keys (C3) — keyring status + rotation */}
      <div className="bg-white border border-slate-200 rounded-lg p-4 shadow-sm space-y-2.5">
        <div className="flex items-center justify-between gap-2">
          <div className="flex items-center gap-2 min-w-0">
            <KeyRound className="w-4 h-4 text-slate-500 shrink-0" />
            <h3 className="text-xs font-semibold text-slate-900 uppercase tracking-wider">
              Seal Signing Keys
            </h3>
          </div>
          {keyring?.status === 'OK' && keyring.keyCount > 0 && (
            <span className="px-2 py-0.5 rounded bg-violet-50 border border-violet-200 text-[10px] font-semibold text-violet-800 uppercase tracking-wide whitespace-nowrap">
              {keyring.keyCount} key{keyring.keyCount === 1 ? '' : 's'} · Ed25519
            </span>
          )}
        </div>

        {keyring?.status === 'CORRUPT' && (
          <div role="alert" className="rounded-md border border-rose-200 bg-rose-50 px-3 py-2 text-[11px] text-rose-900">
            <span className="font-semibold">The signing keyring is corrupt.</span>{' '}
            {keyring.error} Sealing is blocked until an administrator repairs the record — it is never
            silently replaced, because replacing it would orphan every seal signed under the lost keys.
          </div>
        )}
        {keyring?.status === 'ERROR' && (
          <div role="status" className="rounded-md border border-rose-200 bg-rose-50 px-3 py-2 text-[11px] text-rose-900">
            {keyring.error || 'The keyring status could not be read.'}
          </div>
        )}

        {keyring?.status === 'NO_KEYRING' && (
          <p className="text-xs text-slate-500 leading-relaxed">{keyring.note}</p>
        )}

        {keyring?.status === 'OK' && (
          <div className="space-y-2">
            <ul className="divide-y divide-slate-100">
              {(keyring.keys || []).map((k) => (
                <li key={k.keyId} className="py-1.5 flex items-center justify-between gap-3">
                  <div className="min-w-0">
                    <div className="text-xs text-slate-700 font-mono truncate" title={k.keyId}>
                      {k.keyId}
                    </div>
                    <div className="text-[10px] text-slate-400 font-mono">
                      v{k.keyVersion} · created {formatDateTime(k.createdAt)}
                      {k.retiredAt ? ` · retired ${formatDateTime(k.retiredAt)}` : ''}
                    </div>
                  </div>
                  {k.active ? (
                    <span className="px-2 py-0.5 rounded bg-emerald-50 border border-emerald-200 text-[10px] font-semibold text-emerald-800 uppercase tracking-wide whitespace-nowrap">
                      Active
                    </span>
                  ) : (
                    <span className="px-2 py-0.5 rounded bg-slate-100 border border-slate-200 text-[10px] font-semibold text-slate-500 uppercase tracking-wide whitespace-nowrap">
                      Retired
                    </span>
                  )}
                </li>
              ))}
            </ul>

            {keyMessage && (
              <div
                role="status"
                className={`rounded-md border px-3 py-2 text-[11px] ${
                  keyMessage.type === 'success'
                    ? 'border-emerald-200 bg-emerald-50 text-emerald-900'
                    : 'border-rose-200 bg-rose-50 text-rose-900'
                }`}
              >
                {keyMessage.text}
              </div>
            )}

            <div className="flex items-center gap-2 pt-1 border-t border-slate-100">
              {!confirmRotation ? (
                <button
                  type="button"
                  disabled={rotatingKey}
                  onClick={() => setConfirmRotation(true)}
                  className="px-3 py-1.5 bg-white border border-slate-200 rounded-md text-[11px] font-medium text-slate-700 hover:bg-slate-50 transition shadow-sm disabled:opacity-50"
                >
                  Rotate signing key…
                </button>
              ) : (
                <>
                  <button
                    type="button"
                    disabled={rotatingKey}
                    onClick={handleRotateKey}
                    className="px-3 py-1.5 bg-violet-900 hover:bg-violet-800 text-white rounded-md text-[11px] font-semibold transition shadow-sm disabled:opacity-50"
                  >
                    {rotatingKey ? 'Rotating…' : 'Confirm rotation'}
                  </button>
                  <button
                    type="button"
                    disabled={rotatingKey}
                    onClick={() => setConfirmRotation(false)}
                    className="px-3 py-1.5 bg-white border border-slate-200 rounded-md text-[11px] font-medium text-slate-600 hover:bg-slate-50 transition disabled:opacity-50"
                  >
                    Cancel
                  </button>
                </>
              )}
              <p className="text-[11px] text-slate-400 leading-snug">
                Rotation retires the active key and activates a fresh one. Retired keys are retained,
                so every seal signed under them stays verifiable — rotation never invalidates a seal.
              </p>
            </div>
          </div>
        )}

        <p className="text-[11px] text-slate-400 leading-relaxed">
          {keyring?.caveat ||
            'The signing keyring is stored in the same KVS trust domain as the seal records. Signing raises the bar for record alteration (defence in depth); it is NOT a new security boundary. Private key material never leaves the backend.'}
        </p>
      </div>

      {/* Approval behaviour observations */}
      <div className="bg-white border border-slate-200 rounded-lg p-4 shadow-sm space-y-2">
        <div className="flex items-center justify-between">
          <div className="flex items-center gap-2">
            <Activity className="w-4 h-4 text-slate-500" />
            <h3 className="text-xs font-semibold text-slate-900 uppercase tracking-wider">
              Approval Behaviour Observations
            </h3>
          </div>
          <span className="px-2 py-0.5 rounded bg-indigo-50 border border-indigo-200 text-[10px] font-semibold text-indigo-800 uppercase tracking-wide">
            Observation — not a verdict
          </span>
        </div>
        {anomalies?.status === 'ERROR' ? (
          <p className="text-xs text-rose-700">
            The observation pass could not be computed ({anomalies?.error}).
          </p>
        ) : (anomalies?.anomalies || []).length === 0 ? (
          <p className="text-xs text-slate-500 leading-relaxed">
            No behavioural signals in the audited population ({anomalies?.populationCount ?? 0} seals examined).
            Demo artefacts are excluded from this pass, exactly as they are from the KPI census.
          </p>
        ) : (
          <ul className="divide-y divide-slate-100">
            {(anomalies.anomalies || []).map((a, i) => (
              <li key={i} className="py-2 flex items-start gap-3">
                <span className="mt-0.5 px-1.5 py-0.5 rounded bg-amber-50 border border-amber-200 text-[10px] font-semibold text-amber-800 uppercase tracking-wide whitespace-nowrap">
                  {ANOMALY_SIGNAL_LABELS[a.signal] || a.signal}
                </span>
                <div className="min-w-0">
                  <div className="text-xs text-slate-700 leading-relaxed">{a.detail}</div>
                  {(a.evidenceKeys || []).length > 0 && (
                    <div className="mt-1 flex flex-wrap gap-1.5">
                      {a.evidenceKeys.slice(0, 8).map((k) => (
                        <button
                          key={k}
                          type="button"
                          onClick={() => openIssueUrl(k)}
                          className="text-[10px] font-mono text-indigo-700 underline hover:text-indigo-900"
                        >
                          {k}
                        </button>
                      ))}
                      {a.evidenceKeys.length > 8 && (
                        <span className="text-[10px] text-slate-400">+{a.evidenceKeys.length - 8} more</span>
                      )}
                    </div>
                  )}
                </div>
              </li>
            ))}
          </ul>
        )}
        <p className="text-[11px] text-slate-400 leading-relaxed">
          Observations only: heuristic patterns over the recorded register. No signal here blocks anything or
          accuses anyone — the evidence keys above are what a reviewer should look at.
        </p>
      </div>

      {/* Collapsible Sandbox Demo Utility */}
      {showSandbox && (
        <div className="bg-white border border-slate-200 rounded-lg p-4 shadow-sm">
          <div className="flex flex-col md:flex-row md:items-center justify-between gap-4">
            <div className="space-y-1 max-w-2xl">
              <div className="flex items-center gap-2">
                <FlaskConical className="w-4 h-4 text-slate-600" />
                <h2 className="text-xs font-semibold text-slate-900 uppercase tracking-wider">
                  Evaluation Sandbox Seeder
                </h2>
              </div>
              <p className="text-xs text-slate-500 leading-relaxed">
                Generate a sample Confluence deployment runbook linked to a new Jira release ticket to test Segregation of Duties blocking and post-approval tamper detection.
              </p>
            </div>

            <div className="flex items-center gap-2 self-start md:self-center">
              <button
                type="button"
                disabled={seeding}
                onClick={handleResetSandbox}
                className="px-3 py-2 bg-white hover:bg-slate-50 text-slate-700 border border-slate-200 rounded-md font-medium text-xs transition shadow-sm whitespace-nowrap"
              >
                Clear Demo / Legacy Records
              </button>
              <button
                type="button"
                disabled={seeding}
                onClick={handleSeedDemo}
                className="px-4 py-2 bg-violet-900 hover:bg-violet-800 text-white rounded-md font-semibold text-xs transition shadow-sm flex items-center gap-2 whitespace-nowrap"
              >
                <RefreshCw className={`w-3.5 h-3.5 ${seeding ? 'animate-spin' : ''}`} />
                {seeding ? 'Creating Sample Workspace...' : 'Seed Sample Release'}
              </button>
            </div>
          </div>

          {seedResult && (
            <div className={`mt-3 p-3 rounded border text-xs ${
              seedResult.success
                ? 'bg-emerald-50 border-emerald-200 text-emerald-900'
                : 'bg-rose-50 border-rose-200 text-rose-900'
            }`}>
              <div className="font-semibold">{seedResult.message}</div>
              {seedResult.issueKey && (
                <div className="mt-2 flex flex-wrap items-center gap-3">
                  <button
                    type="button"
                    onClick={() => openIssueUrl(seedResult.issueKey, seedResult.issueUrl)}
                    className="inline-flex items-center gap-1 underline font-mono text-emerald-700 hover:text-emerald-900 cursor-pointer font-semibold"
                  >
                    Open Jira Issue: {seedResult.issueKey} <ExternalLink className="w-3 h-3" />
                  </button>
                  <span className="text-slate-400">•</span>
                  <button
                    type="button"
                    onClick={() => openPageUrl(seedResult.pageId, seedResult.pageUrl)}
                    className="inline-flex items-center gap-1 underline text-emerald-700 hover:text-emerald-900 cursor-pointer font-semibold"
                  >
                    Open Confluence Runbook <ExternalLink className="w-3 h-3" />
                  </button>
                </div>
              )}
            </div>
          )}
        </div>
      )}

      {/* Auditor Sampling Matrix Table */}
      <div className="bg-white border border-slate-200 rounded-lg shadow-sm overflow-hidden">
        <div className="px-4 py-3 border-b border-slate-200 flex flex-col sm:flex-row sm:items-center justify-between gap-3 bg-slate-50/50">
          <div>
            <h3 className="font-semibold text-slate-800 text-xs tracking-wider uppercase">
              Auditor Release Sampling Matrix
            </h3>
            <p className="text-[11px] text-slate-500">
              Evidence for SOX Section 404 change-control review — not an audit opinion or sign-off
            </p>
          </div>

          <div className="relative">
            <Search className="w-3.5 h-3.5 absolute left-2.5 top-2.5 text-slate-400" />
            <input
              type="text"
              placeholder="Filter key, status, or signer..."
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              className="pl-8 pr-3 py-1.5 text-xs bg-white border border-slate-200 rounded-md focus:outline-none focus:ring-1 focus:ring-slate-400 w-60"
            />
          </div>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse text-xs">
            <thead>
              <tr className="border-b border-slate-200 bg-slate-50/75 text-slate-500 text-[11px] uppercase tracking-wider font-semibold">
                <th className="py-2.5 px-4">Release Key</th>
                <th className="py-2.5 px-4">Compliance Status</th>
                <th className="py-2.5 px-4">SHA-256 Digest</th>
                <th className="py-2.5 px-4">Approved At</th>
                <th className="py-2.5 px-4">Audited Signer</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100 text-slate-700">
              {filteredSeals.length === 0 ? (
                <tr>
                  <td colSpan={5} className="py-8 text-center text-slate-400 text-xs">
                    No sealed releases recorded yet. Approve a Jira release via Aegis Shield or use Sandbox Demo to test.
                  </td>
                </tr>
              ) : (
                filteredSeals.map((seal, i) => (
                  <tr key={i} className="hover:bg-slate-50/60 transition">
                    <td className="py-2.5 px-4">
                      <button
                        type="button"
                        onClick={() => openIssueUrl(seal.issueKey)}
                        className="font-mono font-semibold text-slate-900 hover:text-indigo-600 underline inline-flex items-center gap-1 cursor-pointer"
                      >
                        {seal.issueKey}
                        <ExternalLink className="w-3 h-3 text-slate-400" />
                      </button>
                      {seal.summary && (
                        <div className="text-[11px] text-slate-500 truncate max-w-[220px] mt-0.5">
                          {seal.summary}
                        </div>
                      )}
                    </td>
                    <td className="py-2.5 px-4">
                      <div className="flex flex-wrap items-center gap-1">
                        <StatusBadge status={seal.status || 'UNSEALED'} />
                        {seal.isDemo === true && <StatusBadge status="DEMO" />}
                      </div>
                    </td>
                    <td className="py-2.5 px-4 font-mono text-[11px] text-slate-500">
                      {seal.hashPreview || 'N/A'}
                    </td>
                    <td className="py-2.5 px-4 text-slate-500 whitespace-nowrap">
                      {seal.sealedAt ? formatDateTime(seal.sealedAt) : '—'}
                    </td>
                    <td className="py-2.5 px-4 text-xs font-medium text-slate-700">
                      {seal.sealedByName || seal.sealedBy || '—'}
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>

        <div className="px-4 py-2 bg-slate-50 border-t border-slate-100 text-[11px] text-slate-400 flex items-center justify-between">
          <span>
            Showing {filteredSeals.length} of {recentSeals.length} most recent seals
            {demoExcluded > 0 ? ` • ${demoExcluded} demo seal${demoExcluded === 1 ? '' : 's'} excluded from the population` : ''}
          </span>
          <span>
            {sealedCount > recentSeals.length
              ? `Window of ${recentSeals.length} of ${sealedCount} audited releases`
              : 'All audited releases shown'}
          </span>
        </div>
      </div>
    </div>
  );
}
