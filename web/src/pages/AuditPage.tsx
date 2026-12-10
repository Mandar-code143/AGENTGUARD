import { useEffect, useState } from 'react';
import { FileCheck2, ShieldCheck, ShieldAlert, Download, Key } from 'lucide-react';
import { api } from '../api';
import type { AuditCheckpoint, AuditEvent, AuditVerificationReport, Role } from '../types';
import { DecisionBadge, formatTimestamp } from '../components/Badges';

export function AuditPage({ userRole }: { userRole: Role }) {
  const canVerify = userRole !== 'AGENT_OPERATOR';
  const [events, setEvents] = useState<AuditEvent[]>([]);
  const [checkpoints, setCheckpoints] = useState<AuditCheckpoint[]>([]);
  const [signerMode, setSignerMode] = useState('');
  const [pubKey, setPubKey] = useState('');
  const [report, setReport] = useState<AuditVerificationReport | null>(null);
  const [verifying, setVerifying] = useState(false);

  async function load() {
    const res = await api.listAuditEvents();
    setEvents(res.events || []);
    setCheckpoints(res.checkpoints || []);
    setSignerMode(res.signer_mode);
    setPubKey(res.public_key_hex);
  }

  useEffect(() => {
    void load();
  }, []);

  async function handleVerify() {
    setVerifying(true);
    try {
      const rep = await api.verifyAudit();
      setReport(rep);
    } finally {
      setVerifying(false);
    }
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h2 className="text-2xl font-bold text-white flex items-center gap-2.5">
            <FileCheck2 className="w-6 h-6 text-emerald-400" /> Audit Trail & Cryptographic Verification
          </h2>
          <p className="text-sm text-slate-400 mt-1">
            Tamper-evident SHA-256 hash chain (<span className="font-mono">H(i) = SHA256(H(i-1) | canonical_event(i))</span>) with periodic Ed25519 signed checkpoints.
          </p>
        </div>
        <div className="flex items-center gap-2">
          {canVerify && (
            <button
              onClick={() => void handleVerify()}
              disabled={verifying}
              className="inline-flex items-center gap-1.5 rounded-lg bg-emerald-600 hover:bg-emerald-500 px-3.5 py-2 text-xs font-semibold text-white cursor-pointer"
            >
              <ShieldCheck className="w-4 h-4" /> {verifying ? 'Verifying...' : 'Verify Chain Integrity'}
            </button>
          )}
          <a
            href="/api/v1/audit/export"
            className="inline-flex items-center gap-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 px-3.5 py-2 text-xs font-medium text-slate-200"
          >
            <Download className="w-4 h-4" /> Export JSON
          </a>
        </div>
      </div>

      {report && (
        <div className={`rounded-xl border p-5 space-y-2 ${report.chain_verified ? 'bg-emerald-950/30 border-emerald-500/40' : 'bg-rose-950/30 border-rose-500/40'}`}>
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2 font-bold text-sm">
              {report.chain_verified ? (
                <ShieldCheck className="w-5 h-5 text-emerald-400" />
              ) : (
                <ShieldAlert className="w-5 h-5 text-rose-400" />
              )}
              <span className={report.chain_verified ? 'text-emerald-300' : 'text-rose-300'}>
                Verification Status: {report.status}
              </span>
            </div>
            <span className="font-mono text-xs text-slate-300">
              Events Verified: {report.total_events} · Last Seq: #{report.last_verified_seq} · Signatures: {report.signature_status} ({report.checkpoints_verified} checkpoints)
            </span>
          </div>
          {report.failure_reason && <div className="text-xs text-rose-300 font-mono">{report.failure_reason}</div>}
          <div className="text-[11px] text-slate-400">{report.honest_limitation_note}</div>
        </div>
      )}

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
        <div className="bg-slate-900 border border-slate-800 rounded-xl p-4">
          <div className="text-xs text-slate-400 flex items-center gap-1.5">
            <Key className="w-3.5 h-3.5 text-sky-400" /> Ed25519 Checkpoint Signer
          </div>
          <div className="text-sm font-semibold text-white mt-1.5">{signerMode === 'configured_env' ? 'Configured Production Key (Env)' : 'Ephemeral Dev Key (Demo Mode)'}</div>
          <div className="text-[11px] font-mono text-slate-500 mt-1 break-all">PubKey: {pubKey || '—'}</div>
        </div>
        <div className="bg-slate-900 border border-slate-800 rounded-xl p-4">
          <div className="text-xs text-slate-400">Signed Checkpoints</div>
          <div className="text-2xl font-bold text-white mt-1">{checkpoints.length}</div>
          <div className="text-[11px] text-slate-500 mt-1">
            Latest: {checkpoints.length > 0 ? `seq #${checkpoints[checkpoints.length - 1].to_seq}` : 'None yet'}
          </div>
        </div>
        <div className="bg-slate-900 border border-slate-800 rounded-xl p-4">
          <div className="text-xs text-slate-400">Recorded Audit Events</div>
          <div className="text-2xl font-bold text-white mt-1">{events.length}</div>
          <div className="text-[11px] text-slate-500 mt-1">Secret-redacted summaries only</div>
        </div>
      </div>

      <div className="bg-slate-900 border border-slate-800 rounded-xl overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="bg-slate-950/60 text-slate-400 border-b border-slate-800">
              <tr>
                <th className="py-3 px-4">Seq</th>
                <th className="py-3 px-3">Timestamp</th>
                <th className="py-3 px-3">Actor & Tool</th>
                <th className="py-3 px-3">Decision</th>
                <th className="py-3 px-3">Redacted Summary</th>
                <th className="py-3 px-4">Hash Chain Link (Prev → Curr)</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70">
              {events.map((ev) => (
                <tr key={ev.event_id} className="hover:bg-slate-800/30 align-top">
                  <td className="py-3 px-4 font-mono font-semibold text-slate-300">#{ev.seq}</td>
                  <td className="py-3 px-3 text-slate-400 whitespace-nowrap">{formatTimestamp(ev.timestamp)}</td>
                  <td className="py-3 px-3">
                    <div className="font-medium text-slate-200">{ev.agent_name || ev.agent_id}</div>
                    <div className="font-mono text-[11px] text-sky-300">{ev.tool}.{ev.action} ({ev.resource})</div>
                  </td>
                  <td className="py-3 px-3"><DecisionBadge decision={ev.decision} /></td>
                  <td className="py-3 px-3 font-mono text-[11px] text-slate-300 max-w-xs break-all">{ev.redacted_payload_summary}</td>
                  <td className="py-3 px-4 font-mono text-[11px] text-slate-400">
                    <div>prev: {ev.previous_audit_hash.slice(0, 14)}...</div>
                    <div className="text-emerald-300">curr: {ev.current_audit_hash.slice(0, 14)}...</div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
