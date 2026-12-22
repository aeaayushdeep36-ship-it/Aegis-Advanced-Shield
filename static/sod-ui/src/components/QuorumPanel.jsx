import React, { useCallback, useEffect, useState } from 'react';
import { invoke } from '@forge/bridge';
import {
  Users,
  ShieldCheck,
  ShieldAlert,
  CircleHelp,
  RefreshCw,
  CircleCheckBig,
  Hourglass
} from 'lucide-react';

/**
 * QuorumPanel — the N-eye quorum surface of the issue panel (C1).
 *
 * Shows the configured policy (or the disclosed legacy model), the
 * approval register with per-entry staleness, and the single action a
 * reviewer needs: recording THEIR OWN approval of the issue's current
 * state. The backend owns every verdict — this panel renders them.
 *
 * Honesty rules carried over from the rest of the app:
 *   - No policy is disclosed as the legacy single-approver model, never
 *     as "quorum satisfied".
 *   - A stale approval is labelled stale, not merely absent.
 *   - A blocked recording shows WHY (conflict / indeterminate / corrupt),
 *     because an unreadable independence record is not a clean one.
 */
export default function QuorumPanel({ issueKey }) {
  const [loading, setLoading] = useState(true);
  const [recording, setRecording] = useState(false);
  const [status, setStatus] = useState(null);
  const [policy, setPolicy] = useState(null);
  const [message, setMessage] = useState(null);

  const load = useCallback(async () => {
    if (!issueKey) {
      setLoading(false);
      return;
    }
    setLoading(true);
    try {
      const [statusResult, policyResult] = await Promise.all([
        invoke('getQuorumStatus', { issueKey }),
        invoke('getQuorumPolicy')
      ]);
      setStatus(statusResult);
      setPolicy(policyResult);
    } catch (err) {
      console.error('Error loading quorum state:', err);
      setStatus({ status: 'ERROR', error: err?.message || 'The quorum state could not be loaded.' });
    } finally {
      setLoading(false);
    }
  }, [issueKey]);

  useEffect(() => {
    load();
  }, [load]);

  const handleRecordApproval = async () => {
    setRecording(true);
    setMessage(null);
    try {
      const result = await invoke('recordQuorumApproval', { issueKey });
      if (result?.status === 'RECORDED') {
        setMessage({ type: 'success', text: result.message || 'Approval recorded.' });
      } else if (result?.status === 'BLOCKED') {
        setMessage({ type: 'warning', text: result.message || 'The approval could not be recorded.' });
      } else {
        setMessage({ type: 'error', text: result?.error || 'The approval could not be recorded.' });
      }
      await load();
    } catch (err) {
      setMessage({ type: 'error', text: err?.message || 'The approval recording failed.' });
    } finally {
      setRecording(false);
    }
  };

  if (loading) {
    return (
      <div className="bg-white border border-slate-200 rounded-lg p-4 flex items-center justify-center gap-2 text-slate-500 text-xs">
        <RefreshCw className="w-3.5 h-3.5 animate-spin" aria-hidden="true" />
        Loading quorum state…
      </div>
    );
  }

  if (status?.status === 'ERROR') {
    return (
      <div className="bg-white border border-slate-200 rounded-lg p-3.5 space-y-2">
        <p className="text-xs text-rose-700 leading-relaxed">
          The quorum state could not be loaded ({status.error}).
        </p>
        <button
          type="button"
          onClick={load}
          className="px-2.5 py-1 bg-slate-50 hover:bg-slate-100 text-slate-700 border border-slate-200 rounded-md text-[11px] font-medium transition"
        >
          Retry
        </button>
      </div>
    );
  }

  if (status?.status === 'CORRUPT') {
    return (
      <div className="bg-amber-50 border border-amber-200 rounded-lg p-3.5 space-y-1">
        <div className="flex items-center gap-1.5 text-amber-900 text-xs font-semibold">
          <ShieldAlert className="w-3.5 h-3.5" aria-hidden="true" />
          Quorum policy record is corrupt
        </div>
        <p className="text-[11px] text-amber-900 leading-relaxed">
          {(status.errors || []).join(' ')} Sealing stays blocked until an administrator repairs the
          policy — a control does not evaluate against a policy it cannot understand.
        </p>
      </div>
    );
  }

  const configured = status?.configured === true;
  const required = status?.required ?? null;
  const current = status?.current ?? 0;
  const staleCount = status?.staleCount ?? 0;
  const approvals = status?.approvals || [];
  const satisfied = status?.satisfied === true;

  return (
    <div className="space-y-2.5">
      {/* Policy state */}
      <div className="bg-white border border-slate-200 rounded-lg p-3 shadow-sm space-y-1.5">
        <div className="flex items-center justify-between gap-2">
          <div className="flex items-center gap-1.5 text-slate-800 text-[11px] font-semibold uppercase tracking-wide">
            <Users className="w-3.5 h-3.5 text-slate-500" aria-hidden="true" />
            N-eye approval quorum
          </div>
          {configured ? (
            <span className={`px-2 py-0.5 rounded-full text-[10px] font-bold border whitespace-nowrap ${
              satisfied
                ? 'bg-emerald-50 text-emerald-800 border-emerald-300'
                : 'bg-slate-100 text-slate-700 border-slate-300'
            }`}>
              {satisfied ? 'QUORUM REACHED' : `${current}/${required} CURRENT`}
            </span>
          ) : (
            <span className="px-2 py-0.5 rounded-full text-[10px] font-bold border bg-slate-100 text-slate-700 border-slate-300 whitespace-nowrap">
              LEGACY MODEL
            </span>
          )}
        </div>

        {configured ? (
          <p className="text-[11px] text-slate-600 leading-relaxed">
            Sealing requires <strong>{required}</strong> distinct independent approver(s) to have recorded
            approval of the issue's <strong>current</strong> state, and the sealing actor must be one of
            them. {staleCount > 0 && (
              <span className="text-amber-800 font-medium">
                {staleCount} approval(s) are stale — recorded before the issue last changed; they do not count.
              </span>
            )}
          </p>
        ) : (
          <p className="text-[11px] text-slate-600 leading-relaxed">
            No quorum policy is configured: the legacy single-independent-approver model is in force, and
            the seal discloses that quorum was not applied. Approvals recorded now do not gate sealing yet.
          </p>
        )}

        {policy?.status === 'CORRUPT' && (
          <p className="text-[11px] text-amber-800 leading-relaxed">
            The stored policy could not be read ({(policy.errors || []).join(' ')}).
          </p>
        )}
      </div>

      {/* Approval register */}
      <div className="bg-white border border-slate-200 rounded-lg overflow-hidden shadow-sm">
        <div className="px-3 py-2 bg-slate-50 border-b border-slate-200 flex items-center justify-between gap-2">
          <span className="font-semibold text-slate-800 text-[11px] uppercase tracking-wide">
            Recorded approvals
          </span>
          <span className="text-[10px] text-slate-500">
            {approvals.length} on register
          </span>
        </div>
        <div className="divide-y divide-slate-100 max-h-52 overflow-y-auto">
          {approvals.length === 0 ? (
            <div className="p-4 text-center text-slate-500 text-xs">
              No approvals recorded for this issue yet.
            </div>
          ) : (
            approvals.map(a => (
              <div key={a.accountId} className="p-2.5 flex items-center justify-between gap-2">
                <div className="min-w-0 flex-1">
                  <div className="font-semibold text-slate-800 text-xs truncate">
                    {a.displayName || a.accountId}
                  </div>
                  <div className="text-[10px] text-slate-500 mt-0.5 font-mono truncate">
                    {a.recordedAt ? new Date(a.recordedAt).toLocaleString() : '—'}
                  </div>
                </div>
                {a.stale ? (
                  <span className="px-2 py-0.5 rounded text-[10px] font-medium bg-amber-50 text-amber-900 border border-amber-300 shrink-0 inline-flex items-center gap-1">
                    <Hourglass className="w-3 h-3" aria-hidden="true" />
                    STALE
                  </span>
                ) : (
                  <span className="px-2 py-0.5 rounded text-[10px] font-medium bg-emerald-50 text-emerald-800 border border-emerald-300 shrink-0 inline-flex items-center gap-1">
                    <CircleCheckBig className="w-3 h-3" aria-hidden="true" />
                    CURRENT
                  </span>
                )}
              </div>
            ))
          )}
        </div>
      </div>

      {/* Action feedback */}
      {message && (
        <div
          role="status"
          aria-live="polite"
          className={`p-2.5 rounded-lg border text-[11px] leading-relaxed ${
            message.type === 'error'
              ? 'bg-rose-50 border-rose-200 text-rose-800'
              : message.type === 'warning'
                ? 'bg-amber-50 border-amber-200 text-amber-900'
                : 'bg-emerald-50 border-emerald-200 text-emerald-800'
          }`}
        >
          {message.text}
        </div>
      )}

      {/* Record my approval */}
      <button
        type="button"
        disabled={recording}
        onClick={handleRecordApproval}
        className="w-full py-2 px-3 rounded-md font-semibold text-xs flex items-center justify-center gap-1.5 transition shadow-sm bg-violet-900 hover:bg-violet-800 text-white disabled:opacity-50 cursor-pointer disabled:cursor-not-allowed"
      >
        {recording ? (
          <RefreshCw className="w-3.5 h-3.5 animate-spin" aria-hidden="true" />
        ) : (
          <ShieldCheck className="w-3.5 h-3.5" aria-hidden="true" />
        )}
        {recording ? 'Recording…' : 'Record my approval of the current state'}
      </button>
      <p className="text-[10px] text-slate-500 leading-snug flex items-start gap-1">
        <CircleHelp className="w-3 h-3 shrink-0 mt-px" aria-hidden="true" />
        <span>
          Recording re-evaluates your independence against the issue's CURRENT state. Contributors and
          unverifiable approvers are refused — a blocked recording is never silently stored.
        </span>
      </p>
    </div>
  );
}