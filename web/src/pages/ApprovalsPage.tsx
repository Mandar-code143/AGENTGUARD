import { useEffect, useState } from 'react';
import { CheckCircle2, XCircle, Clock, ShieldAlert } from 'lucide-react';
import { api } from '../api';
import type { ApprovalRequest, Role } from '../types';
import { RiskPill, StatusBadge, formatTimestamp } from '../components/Badges';

export function ApprovalsPage({ userRole, userId }: { userRole: Role; userId: string }) {
  const canDecide = userRole === 'ORGANIZATION_ADMIN' || userRole === 'SECURITY_ADMIN' || userRole === 'APPROVER';
  const [approvals, setApprovals] = useState<ApprovalRequest[]>([]);
  const [filter, setFilter] = useState<'ALL' | 'PENDING'>('ALL');
  const [notes, setNotes] = useState<Record<string, string>>({});
  const [message, setMessage] = useState('');
  const [error, setError] = useState('');
  const [busyId, setBusyId] = useState('');

  async function load() {
    setError('');
    try {
      const res = await api.listApprovals(filter === 'PENDING' ? 'PENDING' : undefined);
      setApprovals(res.approvals || []);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load approval requests');
    }
  }

  useEffect(() => {
    void load();
  }, [filter]);

  async function handleDecision(id: string, decision: 'APPROVE' | 'REJECT') {
    setBusyId(id);
    setError('');
    setMessage('');
    try {
      const res = await api.decideApproval(id, decision, notes[id] || (decision === 'APPROVE' ? 'Approved after payload review' : 'Rejected by reviewer'));
      setMessage(`Approval ${id} -> ${res.approval.status}${res.evaluation?.executed ? ' (Executed once after permission revalidation)' : ''}`);
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Approval action failed');
    } finally {
      setBusyId('');
    }
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h2 className="text-2xl font-bold text-white flex items-center gap-2.5">
            <Clock className="w-6 h-6 text-amber-400" /> Human Approval Centre
          </h2>
          <p className="text-sm text-slate-400 mt-1">
            Single-use, time-limited, SHA-256 payload-bound authorizations. Backend revalidates agent status & policy before executing once.
          </p>
        </div>
        <div className="flex rounded-lg bg-slate-900 border border-slate-800 p-1">
          <button onClick={() => setFilter('ALL')} className={`px-3 py-1.5 text-xs font-medium rounded-md cursor-pointer ${filter === 'ALL' ? 'bg-sky-600 text-white' : 'text-slate-400'}`}>
            All Requests
          </button>
          <button onClick={() => setFilter('PENDING')} className={`px-3 py-1.5 text-xs font-medium rounded-md cursor-pointer ${filter === 'PENDING' ? 'bg-sky-600 text-white' : 'text-slate-400'}`}>
            Pending Only
          </button>
        </div>
      </div>

      {message && <div className="rounded-lg bg-emerald-500/10 border border-emerald-500/30 p-3 text-xs text-emerald-300">{message}</div>}
      {error && <div className="rounded-lg bg-rose-500/10 border border-rose-500/30 p-3 text-xs text-rose-300">{error}</div>}

      {approvals.length === 0 ? (
        <div className="bg-slate-900 border border-dashed border-slate-800 rounded-xl p-12 text-center text-sm text-slate-500">
          No approval requests found. Trigger <strong>Scenario 4 (CRM Account Update)</strong> in the Security Playground to generate a pending human approval.
        </div>
      ) : (
        <div className="space-y-4">
          {approvals.map((ap) => {
            const isSelf = ap.initiator_user_id === userId;
            return (
              <div key={ap.id} className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-4">
                <div className="flex flex-wrap items-start justify-between gap-4">
                  <div>
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="text-base font-bold text-white">{ap.agent_name}</span>
                      <span className="font-mono text-xs text-sky-300">{ap.tool}.{ap.operation}</span>
                      <span className="font-mono text-xs text-slate-300 bg-slate-800 px-2 py-0.5 rounded">{ap.resource_key}</span>
                      <StatusBadge status={ap.status} />
                      <RiskPill score={ap.risk_score} />
                    </div>
                    <div className="text-xs text-slate-400 mt-1.5">
                      Initiated by <strong className="text-slate-200">{ap.initiator_email}</strong> · Created {formatTimestamp(ap.created_at)} · Expires {formatTimestamp(ap.expires_at)}
                    </div>
                  </div>
                  <div className="text-[11px] font-mono text-slate-500">
                    Hash: {ap.payload_hash.slice(0, 18)}... · Policy v{ap.policy_version}
                  </div>
                </div>

                <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
                  <div className="rounded-lg bg-slate-950 border border-slate-800 p-3">
                    <div className="text-[11px] font-semibold uppercase tracking-wider text-slate-400 mb-1">Redacted Parameters</div>
                    <pre className="text-xs font-mono text-slate-200 whitespace-pre-wrap break-all">{ap.redacted_args}</pre>
                  </div>
                  <div className="rounded-lg bg-slate-950 border border-slate-800 p-3">
                    <div className="text-[11px] font-semibold uppercase tracking-wider text-slate-400 mb-1">Policy & Risk Explanation</div>
                    <p className="text-xs text-slate-300 leading-relaxed">{ap.policy_reason}</p>
                    {ap.approver_email && (
                      <div className="text-[11px] text-slate-400 mt-2 pt-2 border-t border-slate-800">
                        Reviewed by <strong>{ap.approver_email}</strong> ({ap.decision_note})
                      </div>
                    )}
                    {ap.execution_result && (
                      <div className="text-[11px] font-mono text-emerald-300 mt-1">Result: {ap.execution_result}</div>
                    )}
                  </div>
                </div>

                {ap.status === 'PENDING' && (
                  <div className="flex flex-wrap items-center justify-between gap-3 pt-2 border-t border-slate-800/80">
                    {!canDecide ? (
                      <div className="text-xs text-amber-300 flex items-center gap-1.5">
                        <ShieldAlert className="w-4 h-4" /> Your role ({userRole}) cannot approve requests. Sign in as APPROVER or SECURITY_ADMIN.
                      </div>
                    ) : isSelf ? (
                      <div className="text-xs text-rose-300 flex items-center gap-1.5">
                        <ShieldAlert className="w-4 h-4" /> Separation of duties: you initiated this action and cannot self-approve it. Sign in as another APPROVER (e.g. Rohan Kapoor).
                      </div>
                    ) : (
                      <>
                        <input
                          value={notes[ap.id] || ''}
                          onChange={(e) => setNotes({ ...notes, [ap.id]: e.target.value })}
                          placeholder="Optional reviewer decision note..."
                          className="flex-1 min-w-[240px] rounded-lg bg-slate-950 border border-slate-700 px-3 py-1.5 text-xs text-slate-100"
                        />
                        <div className="flex items-center gap-2">
                          <button
                            disabled={busyId === ap.id}
                            onClick={() => void handleDecision(ap.id, 'REJECT')}
                            className="inline-flex items-center gap-1.5 rounded-lg bg-rose-600/80 hover:bg-rose-500 px-3.5 py-2 text-xs font-semibold text-white cursor-pointer"
                          >
                            <XCircle className="w-4 h-4" /> Reject
                          </button>
                          <button
                            disabled={busyId === ap.id}
                            onClick={() => void handleDecision(ap.id, 'APPROVE')}
                            className="inline-flex items-center gap-1.5 rounded-lg bg-emerald-600 hover:bg-emerald-500 px-3.5 py-2 text-xs font-semibold text-white cursor-pointer"
                          >
                            <CheckCircle2 className="w-4 h-4" /> Approve & Execute Once
                          </button>
                        </div>
                      </>
                    )}
                  </div>
                )}
              </div>
            );
          })}
        </div>
      )}
    </div>
  );
}
