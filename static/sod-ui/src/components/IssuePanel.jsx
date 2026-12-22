import React, { useCallback, useEffect, useState } from 'react';
import { invoke } from '@forge/bridge';
import {
  RefreshCw,
  FileCheck,
  ExternalLink,
  Lock,
  CircleHelp,
  TriangleAlert,
  FlaskConical
} from 'lucide-react';
import HashCompareCard from './HashCompareCard';
import ProofTimeline from './ProofTimeline';
import QuorumPanel from './QuorumPanel';
import StatusBadge from './StatusBadge';
import { deriveState } from '../lib/complianceState';
import { getSignatureMeta, SIGNATURE_TONES, formatSignatureKey } from '../lib/signatureState';
import { openAtlassianUrl } from '../lib/urls';

/**
 * IssuePanel — the Aegis Shield compliance panel for a Jira issue.
 *
 * The verdict rules live in `lib/complianceState.js` so they can be unit
 * tested directly and so every part of the panel agrees on one answer.
 */
export default function IssuePanel({ context }) {
  const [loading, setLoading] = useState(true);
  const [actionLoading, setActionLoading] = useState(false);
  const [data, setData] = useState(null);
  const [message, setMessage] = useState(null);
  const [activeTab, setActiveTab] = useState('overview');

  const issueKey = context?.extension?.issue?.key || '';

  const loadComplianceState = useCallback(async () => {
    if (!issueKey) {
      setLoading(false);
      return;
    }
    setLoading(true);
    try {
      const result = await invoke('getIssueClearance', { issueKey });
      setData(result);
    } catch (err) {
      console.error('Error loading clearance:', err);
      setData({
        status: 'ERROR',
        error: err?.message || 'The compliance state could not be loaded.',
        sealStatus: 'ERROR'
      });
    } finally {
      setLoading(false);
    }
  }, [issueKey]);

  useEffect(() => {
    loadComplianceState();
  }, [loadComplianceState]);

  const handleSeal = async () => {
    setActionLoading(true);
    setMessage(null);
    try {
      const result = await invoke('approveAndSeal', { issueKey });

      if (result?.status === 'BLOCKED') {
        setMessage({
          type: 'error',
          text: result.message || 'Approval blocked: the compliance check did not pass.'
        });
      } else if (result?.status === 'ERROR') {
        setMessage({
          type: 'error',
          text: result.error || 'The issue could not be sealed.'
        });
      } else {
        setMessage({
          type: 'success',
          text: result?.message || 'Release cryptographically sealed with SHA-256.'
        });
      }
      await loadComplianceState();
    } catch (err) {
      setMessage({ type: 'error', text: err?.message || 'The seal operation failed.' });
    } finally {
      setActionLoading(false);
    }
  };

  const handleReverify = async () => {
    setActionLoading(true);
    setMessage(null);
    try {
      const result = await invoke('reverifySeal', { issueKey });

      // Merge the re-verification into the current view so the hash card
      // updates without a second round trip.
      setData(prev => ({ ...(prev || {}), ...result }));

      if (result?.tampered) {
        setMessage({
          type: 'error',
          text: 'Post-approval drift detected. The live state no longer matches the sealed hash.'
        });
      } else if (result?.indeterminate) {
        // NOT a pass. The seal could not be fully re-verified.
        setMessage({
          type: 'warning',
          text:
            `Verification incomplete — could not read: ${(result.failedSources || []).join(', ') || 'unknown source'}. ` +
            'The seal has NOT been shown to be intact. Retry once the sources are reachable.'
        });
      } else if (result?.sealed) {
        setMessage({
          type: 'success',
          text: 'Integrity verified: the live state matches the approved seal (0 drift).'
        });
      } else {
        setMessage({ type: 'info', text: 'This issue is not sealed yet.' });
      }
    } catch (err) {
      setMessage({ type: 'error', text: err?.message || 'The re-verification failed.' });
    } finally {
      setActionLoading(false);
    }
  };

  const handleExport = async () => {
    setActionLoading(true);
    setMessage(null);
    try {
      const result = await invoke('exportAuditReport', { issueKey });
      if (result?.status === 'EXPORTED') {
        setMessage({
          type: 'success',
          text: `Audit report published: ${result.pageTitle}`,
          url: result.pageUrl
        });
      } else {
        setMessage({ type: 'error', text: result?.error || 'The audit report could not be exported.' });
      }
    } catch (err) {
      setMessage({ type: 'error', text: err?.message || 'The audit export failed.' });
    } finally {
      setActionLoading(false);
    }
  };

  if (loading) {
    return (
      <div className="p-5 bg-slate-50 min-h-[220px] flex flex-col items-center justify-center text-slate-500">
        <RefreshCw className="w-5 h-5 animate-spin text-slate-400 mb-2" aria-hidden="true" />
        <span className="text-xs font-medium text-center">Evaluating SoD & cryptographic seal…</span>
      </div>
    );
  }

  const state = deriveState(data);
  const failedSources = state.failedSources || [];

  const bannerClasses = state.isTampered
    ? 'bg-rose-50 border-rose-200 text-rose-800'
    : state.isIndeterminate
      ? 'bg-indigo-50 border-indigo-200 text-indigo-900'
      : state.isConflict
        ? 'bg-amber-50 border-amber-200 text-amber-900'
        : state.isSealed
          ? 'bg-emerald-50/70 border-emerald-200 text-emerald-800'
          : 'bg-slate-50 border-slate-200 text-slate-700';

  return (
    <div className="bg-slate-50 text-slate-900 text-xs p-2.5 space-y-2.5 font-sans max-w-full">
      {/* Status banner */}
      <div className="bg-white border border-slate-200 rounded-lg p-3 shadow-sm space-y-2.5">
        <div className="flex items-center justify-between gap-2">
          <div className="flex items-center gap-2 min-w-0">
            <img
              src="./aegis-logo.jpg"
              alt=""
              className={`w-7 h-7 rounded-md object-cover shrink-0 ring-2 ${
                state.isTampered
                  ? 'ring-rose-500'
                  : state.isIndeterminate
                    ? 'ring-indigo-400'
                    : state.isConflict
                      ? 'ring-amber-400'
                      : state.isSealed
                        ? 'ring-emerald-500'
                        : 'ring-slate-200'
              }`}
            />
            <div className="min-w-0">
              <h2 className="font-semibold text-slate-900 text-xs truncate flex items-center gap-1.5">
                <span className="truncate">Aegis Shield</span>
                <span className="px-1.5 py-px rounded bg-violet-100 text-violet-900 border border-violet-300 text-[9px] font-bold uppercase tracking-wider shrink-0">
                  Advanced
                </span>
              </h2>
              <p className="text-[10px] text-slate-500 truncate">SOX 404 dual-control · N-eye quorum · signed records</p>
            </div>
          </div>

          <div className="flex items-center gap-1.5 shrink-0">
            <button
              type="button"
              onClick={loadComplianceState}
              title="Refresh compliance state"
              aria-label="Refresh compliance state"
              className="p-1 rounded hover:bg-slate-100 text-slate-400 hover:text-slate-700 transition"
            >
              <RefreshCw className="w-3.5 h-3.5" aria-hidden="true" />
            </button>
            {/* Seal record signature verdict (C3). Shown only on a sealed
                issue; the full disclosure travels in the title tooltip. */}
            {data?.sealed && data?.signature && (
              <SignaturePill signature={data.signature} />
            )}
            <StatusBadge status={state.status} />
          </div>
        </div>

        <div className={`p-2.5 rounded-md border text-[11px] leading-relaxed ${bannerClasses}`}>
          <p>
            <strong>{state.headline}:</strong> {state.detail}
          </p>

          {/* Coverage gap disclosure — the operator must know WHY the check
              could not be completed, and which sources to fix. */}
          {state.isIndeterminate && failedSources.length > 0 && (
            <p className="mt-1.5 pt-1.5 border-t border-indigo-200/70 flex items-start gap-1">
              <CircleHelp className="w-3.5 h-3.5 shrink-0 mt-px" aria-hidden="true" />
              <span>
                <span className="font-semibold">Unavailable sources:</span>{' '}
                <span className="font-mono text-[10px]">{failedSources.join(', ')}</span>
              </span>
            </p>
          )}

          {/* Sandbox demo disclosure. A demo seal demonstrates that the
              control functions; it is not a record that a production change
              was controlled, and it is excluded from the audited population
              and from the SOX ledger. */}
          {data?.isDemo === true && (
            <p className="mt-1.5 pt-1.5 border-t border-indigo-200/70 flex items-start gap-1">
              <FlaskConical className="w-3.5 h-3.5 shrink-0 mt-px" aria-hidden="true" />
              <span>
                <span className="font-semibold">Sandbox demo content.</span>{' '}
                This issue was seeded by the demo scenario. Its seal is excluded from the audited
                population and from the published SOX ledger.
              </span>
            </p>
          )}

          {/* Eligible reviewers — only offered on a genuine conflict. */}
          {state.isConflict && (data?.cleanApprovers?.length || 0) > 0 && (
            <div className="mt-1.5 pt-1.5 border-t border-amber-200/70">
              <span className="text-[10px] font-semibold uppercase tracking-wide text-amber-900 block mb-1">
                Eligible independent reviewers
              </span>
              <div className="flex flex-wrap gap-1">
                {data.cleanApprovers.map(approver => (
                  <span
                    key={approver.accountId}
                    className="px-2 py-0.5 rounded bg-white/80 border border-amber-300 text-amber-900 font-medium text-[10px]"
                  >
                    {approver.displayName || approver.accountId}
                  </span>
                ))}
              </div>
            </div>
          )}
        </div>
      </div>

      {/* Action feedback */}
      {message && (
        <div
          role="status"
          aria-live="polite"
          className={`p-2.5 rounded-lg border text-[11px] flex items-start justify-between gap-2 ${
            message.type === 'error'
              ? 'bg-rose-50 border-rose-200 text-rose-800'
              : message.type === 'warning'
                ? 'bg-amber-50 border-amber-200 text-amber-900'
                : message.type === 'success'
                  ? 'bg-emerald-50 border-emerald-200 text-emerald-800'
                  : 'bg-blue-50 border-blue-200 text-blue-800'
          }`}
        >
          <div className="flex-1 min-w-0">
            <p className="font-medium break-words">{message.text}</p>
            {message.url && (
              <button
                type="button"
                onClick={() => openAtlassianUrl(message.url)}
                className="inline-flex items-center gap-1 text-emerald-700 underline font-semibold mt-1 cursor-pointer"
              >
                Open audit report <ExternalLink className="w-3 h-3" aria-hidden="true" />
              </button>
            )}
          </div>
          <button
            type="button"
            onClick={() => setMessage(null)}
            aria-label="Dismiss message"
            className="text-slate-400 hover:text-slate-600 text-xs shrink-0"
          >
            ✕
          </button>
        </div>
      )}

      {/* Tabs */}
      <div className="grid grid-cols-4 border border-slate-200 bg-white rounded-lg p-0.5 shadow-sm" role="tablist">
        {[
          { id: 'overview', label: 'Seal & Hash' },
          { id: 'contributors', label: 'Actors', count: data?.contributors?.length || 0 },
          { id: 'quorum', label: 'Quorum' },
          { id: 'audit', label: 'Timeline' }
        ].map(tab => (
          <button
            key={tab.id}
            type="button"
            role="tab"
            aria-selected={activeTab === tab.id}
            onClick={() => setActiveTab(tab.id)}
            className={`py-1.5 px-1.5 rounded-md text-[11px] font-semibold transition whitespace-nowrap flex items-center justify-center gap-1 ${
              activeTab === tab.id
                ? 'bg-violet-900 text-white shadow-sm'
                : 'text-slate-600 hover:text-slate-900'
            }`}
          >
            <span>{tab.label}</span>
            {typeof tab.count === 'number' && tab.count > 0 && (
              <span className={`px-1.5 rounded-full text-[10px] ${
                activeTab === tab.id ? 'bg-violet-700 text-violet-100' : 'bg-slate-100 text-slate-600'
              }`}>
                {tab.count}
              </span>
            )}
          </button>
        ))}
      </div>

      {/* Tab 1 — seal and hash */}
      {activeTab === 'overview' && (
        <div className="space-y-2.5">
          <HashCompareCard
            sealedHash={data?.sealedHash}
            liveHash={data?.liveHash}
            diff={data?.diff}
            sealedAt={data?.sealedAt}
            // A matching digest over an incomplete read is not a clean
            // verification. The card must not say "0 Drift" there.
            indeterminate={state.isIndeterminate}
          />

          {!data?.sealed && (
            <div className="bg-white border border-slate-200 rounded-lg p-3.5 text-center space-y-1.5">
              <Lock className="w-5 h-5 text-slate-400 mx-auto" aria-hidden="true" />
              <div className="font-semibold text-slate-800 text-xs">No cryptographic seal applied</div>
              <p className="text-[11px] text-slate-500 leading-relaxed">
                An independent reviewer must approve this release to lock a SHA-256 snapshot across Jira and Confluence.
              </p>
            </div>
          )}

          {/* Partial coverage notice on the hash tab — the digest may look
              clean while the evaluation behind it was incomplete. */}
          {state.isIndeterminate && (
            <div className="bg-indigo-50 border border-indigo-200 rounded-lg p-2.5 text-[11px] text-indigo-900 flex items-start gap-1.5">
              <TriangleAlert className="w-3.5 h-3.5 shrink-0 mt-px" aria-hidden="true" />
              <span>
                The hashes below are the best available reading, but the verification was incomplete.
                A matching digest is <strong>not</strong> proof of integrity while a source is unreachable.
              </span>
            </div>
          )}
        </div>
      )}

      {/* Tab 2 — contributors */}
      {activeTab === 'contributors' && (
        <div className="bg-white border border-slate-200 rounded-lg overflow-hidden shadow-sm">
          <div className="px-3 py-2 bg-slate-50 border-b border-slate-200 flex items-center justify-between gap-2">
            <span className="font-semibold text-slate-800 text-[11px] uppercase tracking-wide">
              Detected contributors
            </span>
            <span className="text-[10px] text-slate-500">Blocked from approving</span>
          </div>
          <div className="divide-y divide-slate-100 max-h-60 overflow-y-auto">
            {(!data?.contributors || data.contributors.length === 0) ? (
              <div className="p-4 text-center text-slate-500 text-xs">
                {state.isIndeterminate
                  ? 'The contributor list could not be fully retrieved.'
                  : 'No contributors detected'}
              </div>
            ) : (
              data.contributors.map((c, idx) => {
                const isConflicted = (data.conflicts || []).some(conf => conf.accountId === c.accountId);
                const label = c.displayName || c.accountId;
                return (
                  <div key={idx} className="p-2.5 flex items-center justify-between gap-2 hover:bg-slate-50/50">
                    <div className="min-w-0 flex-1">
                      <div className="font-semibold text-slate-800 text-xs flex items-center gap-1.5 truncate">
                        <span className="truncate">{label}</span>
                        {isConflicted && (
                          <span className="px-1.5 py-0.2 rounded text-[9px] font-bold bg-rose-100 text-rose-700 border border-rose-200 shrink-0">
                            YOU (BLOCKED)
                          </span>
                        )}
                      </div>
                      <div className="text-[10px] text-slate-500 mt-0.5 truncate">{c.role}</div>
                    </div>
                    <span className="px-2 py-0.5 rounded text-[10px] font-medium bg-slate-100 text-slate-600 border border-slate-200 shrink-0">
                      {c.source}
                    </span>
                  </div>
                );
              })
            )}
          </div>
        </div>
      )}

      {/* Tab 3 — N-eye quorum (C1) */}
      {activeTab === 'quorum' && (
        <QuorumPanel issueKey={issueKey} />
      )}

      {/* Tab 4 — proof timeline */}
      {activeTab === 'audit' && (
        <ProofTimeline
          sealed={data?.sealed}
          sealedAt={data?.sealedAt}
          sealedBy={data?.sealedBy}
          sealedByName={data?.sealedByName}
          tamperEvents={data?.tamperEvents}
          isTampered={state.isTampered}
          issueKey={issueKey}
          cleared={data?.clearanceVerdict === 'CLEARED'}
          clearanceVerdict={data?.clearanceVerdict}
          indeterminate={state.isIndeterminate}
          partialCoverage={Boolean(data?.partialCoverage)}
          isDemo={data?.isDemo === true}
        />
      )}

      {/* Action footer */}
      <div className="bg-white border border-slate-200 rounded-lg p-2.5 shadow-sm space-y-2">
        <button
          type="button"
          disabled={actionLoading || !state.canSeal}
          onClick={handleSeal}
          className={`w-full py-2 px-3 rounded-md font-semibold text-xs flex items-center justify-center gap-1.5 transition shadow-sm ${
            !state.canSeal
              ? 'bg-slate-100 text-slate-500 border border-slate-200 cursor-not-allowed'
              : 'bg-violet-900 hover:bg-violet-800 text-white cursor-pointer'
          }`}
        >
          <Lock className="w-3.5 h-3.5" aria-hidden="true" />
          {state.isTampered
            ? 'Re-seal release (SHA-256)'
            : state.isSealed
              ? 'Update SHA-256 seal'
              : 'Approve & seal release (SHA-256)'}
        </button>

        {!state.canSeal && !state.isTampered && (
          <p className="text-[10px] text-slate-500 leading-snug">
            {state.isIndeterminate
              ? 'Sealing is unavailable until every source can be read — a seal must be taken over fully verified evidence.'
              : 'Sealing is unavailable to you because you contributed to this change.'}
          </p>
        )}

        <div className="grid grid-cols-2 gap-2">
          <button
            type="button"
            disabled={actionLoading}
            onClick={handleReverify}
            className="py-1.5 px-2.5 rounded-md font-medium text-[11px] bg-slate-50 hover:bg-slate-100 text-slate-700 transition border border-slate-200 flex items-center justify-center gap-1.5"
          >
            <RefreshCw className={`w-3 h-3 ${actionLoading ? 'animate-spin' : ''}`} aria-hidden="true" />
            Re-verify
          </button>

          <button
            type="button"
            disabled={actionLoading}
            onClick={handleExport}
            className="py-1.5 px-2.5 rounded-md font-medium text-[11px] bg-slate-50 hover:bg-slate-100 text-slate-700 transition border border-slate-200 flex items-center justify-center gap-1.5"
          >
            <FileCheck className="w-3 h-3 text-slate-500" aria-hidden="true" />
            Confluence report
          </button>
        </div>
      </div>
    </div>
  );
}

/**
 * SignaturePill — the compact seal-signature verdict badge (C3).
 *
 * Renders the backend's four-state verdict with its tone and the full
 * disclosure in the title tooltip. An absent/unknown verdict is shown as
 * UNKNOWN, never as a pass.
 */
function SignaturePill({ signature }) {
  const meta = getSignatureMeta(signature);
  const toneClasses = SIGNATURE_TONES[meta.tone] || SIGNATURE_TONES.slate;
  const keyHint = formatSignatureKey(signature?.keyId);
  return (
    <span
      title={`${meta.detail}${keyHint ? ` Signing key: ${signature.keyId}` : ''}${signature?.reason ? ` Reason: ${signature.reason}` : ''}`}
      className={`px-2 py-0.5 rounded-full text-[10px] font-bold border whitespace-nowrap ${toneClasses}`}
    >
      {meta.shortLabel}
    </span>
  );
}
