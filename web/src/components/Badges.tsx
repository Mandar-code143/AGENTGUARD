import type { Decision, AgentStatus, ApprovalStatus } from '../types';

export function DecisionBadge({ decision }: { decision: Decision | string }) {
  const styles: Record<string, string> = {
    ALLOW: 'bg-emerald-500/15 text-emerald-300 border-emerald-500/30',
    REQUIRE_APPROVAL: 'bg-amber-500/15 text-amber-300 border-amber-500/30',
    DENY: 'bg-rose-500/15 text-rose-300 border-rose-500/30',
    TAMPERING_DETECTED: 'bg-rose-500/15 text-rose-300 border-rose-500/30',
  };
  return (
    <span className={`inline-flex items-center rounded-md border px-2 py-0.5 text-xs font-semibold tracking-wide ${styles[decision] || 'bg-slate-700 text-slate-200 border-slate-600'}`}>
      {decision}
    </span>
  );
}

export function StatusBadge({ status }: { status: AgentStatus | ApprovalStatus | string }) {
  const styles: Record<string, string> = {
    ACTIVE: 'bg-emerald-500/15 text-emerald-300 border-emerald-500/30',
    EXECUTED: 'bg-emerald-500/15 text-emerald-300 border-emerald-500/30',
    APPROVED: 'bg-sky-500/15 text-sky-300 border-sky-500/30',
    PENDING: 'bg-amber-500/15 text-amber-300 border-amber-500/30',
    SUSPENDED: 'bg-rose-500/15 text-rose-300 border-rose-500/30',
    REJECTED: 'bg-rose-500/15 text-rose-300 border-rose-500/30',
    EXPIRED: 'bg-slate-600/25 text-slate-300 border-slate-500/30',
    EXECUTION_FAILED: 'bg-rose-500/15 text-rose-300 border-rose-500/30',
  };
  return (
    <span className={`inline-flex items-center rounded-md border px-2 py-0.5 text-xs font-medium ${styles[status] || 'bg-slate-800 text-slate-300 border-slate-700'}`}>
      {status}
    </span>
  );
}

export function ClassificationBadge({ level }: { level: string }) {
  const styles: Record<string, string> = {
    PUBLIC: 'bg-slate-700/60 text-slate-300 border-slate-600',
    INTERNAL: 'bg-sky-500/15 text-sky-300 border-sky-500/30',
    CONFIDENTIAL: 'bg-amber-500/15 text-amber-300 border-amber-500/30',
    RESTRICTED: 'bg-rose-500/15 text-rose-300 border-rose-500/30',
  };
  return (
    <span className={`inline-flex items-center rounded border px-2 py-0.5 text-[11px] font-semibold ${styles[level] || 'bg-slate-800 text-slate-300 border-slate-700'}`}>
      {level}
    </span>
  );
}

export function RiskPill({ score }: { score: number }) {
  let cls = 'bg-emerald-500/15 text-emerald-300 border-emerald-500/30';
  let label = 'LOW';
  if (score >= 85) {
    cls = 'bg-rose-500/20 text-rose-300 border-rose-500/40';
    label = 'CRITICAL';
  } else if (score >= 60) {
    cls = 'bg-rose-500/15 text-rose-300 border-rose-500/30';
    label = 'HIGH';
  } else if (score >= 30) {
    cls = 'bg-amber-500/15 text-amber-300 border-amber-500/30';
    label = 'MEDIUM';
  }
  return (
    <span className={`inline-flex items-center gap-1 rounded border px-2 py-0.5 text-xs font-semibold tabular-nums ${cls}`}>
      {score}/100 · {label}
    </span>
  );
}

export function formatTimestamp(ts?: string) {
  if (!ts) return '—';
  const d = new Date(ts);
  if (Number.isNaN(d.getTime())) return ts;
  return d.toLocaleString(undefined, {
    month: 'short',
    day: '2-digit',
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
  });
}
