import { useEffect, useState } from 'react';
import { Bot, Activity, ShieldCheck, Ban, Clock, AlertTriangle, RefreshCw } from 'lucide-react';
import { BarChart, Bar, XAxis, YAxis, Tooltip, ResponsiveContainer, Cell } from 'recharts';
import { api } from '../api';
import type { AuditEvent, DashboardSummary, SecurityAlert } from '../types';
import { DecisionBadge, RiskPill, formatTimestamp } from '../components/Badges';

export function OverviewPage({ onNavigate }: { onNavigate: (tab: string) => void }) {
  const [summary, setSummary] = useState<DashboardSummary | null>(null);
  const [events, setEvents] = useState<AuditEvent[]>([]);
  const [alerts, setAlerts] = useState<SecurityAlert[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');

  async function load() {
    setLoading(true);
    setError('');
    try {
      const data = await api.dashboardSummary();
      setSummary(data.summary);
      setEvents(data.recent_events || []);
      setAlerts(data.recent_alerts || []);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load overview');
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    void load();
  }, []);

  const riskData = summary
    ? [
        { bucket: 'Low (0-29)', count: summary.risk_distribution.low || 0, color: '#10b981' },
        { bucket: 'Medium (30-59)', count: summary.risk_distribution.medium || 0, color: '#f59e0b' },
        { bucket: 'High (60-84)', count: summary.risk_distribution.high || 0, color: '#f97316' },
        { bucket: 'Critical (85+)', count: summary.risk_distribution.critical || 0, color: '#ef4444' },
      ]
    : [];

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h2 className="text-2xl font-bold text-white">Governance Overview</h2>
          <p className="text-sm text-slate-400 mt-1">
            Live metrics computed directly from gateway enforcement events, approvals, and audit records.
          </p>
        </div>
        <div className="flex items-center gap-2">
          <button
            onClick={() => onNavigate('playground')}
            className="rounded-lg bg-sky-600 hover:bg-sky-500 px-3.5 py-2 text-xs font-semibold text-white transition cursor-pointer"
          >
            Open Security Playground
          </button>
          <button
            onClick={() => void load()}
            disabled={loading}
            className="inline-flex items-center gap-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 px-3 py-2 text-xs font-medium text-slate-200 transition cursor-pointer"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
            Refresh
          </button>
        </div>
      </div>

      {error && (
        <div className="rounded-lg bg-rose-500/10 border border-rose-500/30 p-3 text-sm text-rose-300">
          {error}
        </div>
      )}

      <div className="grid grid-cols-2 lg:grid-cols-5 gap-4">
        <StatCard icon={<Bot className="w-4 h-4 text-sky-400" />} label="Active Agents" value={summary?.active_agents ?? 0} sub={`${summary?.suspended_agents ?? 0} suspended`} />
        <StatCard icon={<Activity className="w-4 h-4 text-slate-300" />} label="Total Actions" value={summary?.total_actions ?? 0} sub="Gateway evaluated" />
        <StatCard icon={<ShieldCheck className="w-4 h-4 text-emerald-400" />} label="Allowed Actions" value={summary?.allowed_actions ?? 0} sub="Permitted & executed" />
        <StatCard icon={<Ban className="w-4 h-4 text-rose-400" />} label="Blocked Actions" value={summary?.blocked_actions ?? 0} sub="Zero side effects" />
        <StatCard icon={<Clock className="w-4 h-4 text-amber-400" />} label="Pending Approvals" value={summary?.pending_approvals ?? 0} sub={`${summary?.open_alerts ?? 0} security alerts`} />
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
        <div className="lg:col-span-5 bg-slate-900 border border-slate-800 rounded-xl p-5">
          <h3 className="text-sm font-semibold text-white">Contextual Risk Distribution</h3>
          <p className="text-xs text-slate-400 mt-0.5 mb-4">Audit events grouped by 0–100 risk score band</p>
          <div className="h-56">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={riskData}>
                <XAxis dataKey="bucket" tick={{ fill: '#94a3b8', fontSize: 11 }} axisLine={{ stroke: '#334155' }} tickLine={false} />
                <YAxis allowDecimals={false} tick={{ fill: '#94a3b8', fontSize: 11 }} axisLine={{ stroke: '#334155' }} tickLine={false} />
                <Tooltip
                  contentStyle={{ backgroundColor: '#0f172a', borderColor: '#334155', color: '#f8fafc', fontSize: '12px' }}
                />
                <Bar dataKey="count" radius={[6, 6, 0, 0]}>
                  {riskData.map((entry) => (
                    <Cell key={entry.bucket} fill={entry.color} />
                  ))}
                </Bar>
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>

        <div className="lg:col-span-7 bg-slate-900 border border-slate-800 rounded-xl p-5">
          <div className="flex items-center justify-between mb-3">
            <div>
              <h3 className="text-sm font-semibold text-white">Recent Security Alerts</h3>
              <p className="text-xs text-slate-400">Latest DLP blocks, injections, unauthorized attempts, and suspensions</p>
            </div>
            <button onClick={() => onNavigate('alerts')} className="text-xs text-sky-400 hover:text-sky-300 cursor-pointer">
              View all
            </button>
          </div>
          {alerts.length === 0 ? (
            <div className="text-xs text-slate-500 py-10 text-center border border-dashed border-slate-800 rounded-lg">
              No security alerts recorded yet. Run an attack scenario in the Security Playground to observe live detections.
            </div>
          ) : (
            <div className="space-y-2.5 max-h-56 overflow-y-auto pr-1">
              {alerts.map((al) => (
                <div key={al.id} className="rounded-lg bg-slate-950/70 border border-slate-800 p-3 flex items-start gap-3">
                  <AlertTriangle className="w-4 h-4 text-rose-400 shrink-0 mt-0.5" />
                  <div className="min-w-0 flex-1">
                    <div className="flex items-center justify-between gap-2">
                      <span className="text-xs font-semibold text-slate-100 truncate">{al.title}</span>
                      <span className="text-[11px] font-mono text-rose-300 shrink-0">{al.severity}</span>
                    </div>
                    <p className="text-xs text-slate-400 mt-0.5 line-clamp-2">{al.description}</p>
                    <div className="text-[11px] text-slate-500 mt-1">{al.category} · {formatTimestamp(al.created_at)}</div>
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>
      </div>

      <div className="bg-slate-900 border border-slate-800 rounded-xl p-5">
        <div className="flex items-center justify-between mb-3">
          <div>
            <h3 className="text-sm font-semibold text-white">Recent Gateway Activity</h3>
            <p className="text-xs text-slate-400">Most recent audited agent-to-tool action evaluations</p>
          </div>
          <button onClick={() => onNavigate('activity')} className="text-xs text-sky-400 hover:text-sky-300 cursor-pointer">
            Live Activity
          </button>
        </div>
        {events.length === 0 ? (
          <div className="text-xs text-slate-500 py-8 text-center border border-dashed border-slate-800 rounded-lg">
            No action events recorded yet.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="text-slate-400 border-b border-slate-800">
                <tr>
                  <th className="py-2 pr-3 font-medium">Time</th>
                  <th className="py-2 pr-3 font-medium">Agent</th>
                  <th className="py-2 pr-3 font-medium">Tool · Action</th>
                  <th className="py-2 pr-3 font-medium">Resource</th>
                  <th className="py-2 pr-3 font-medium">Risk</th>
                  <th className="py-2 pr-3 font-medium">Decision</th>
                  <th className="py-2 font-medium">Outcome</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {events.map((ev) => (
                  <tr key={ev.event_id} className="hover:bg-slate-800/30">
                    <td className="py-2.5 pr-3 text-slate-400 whitespace-nowrap">{formatTimestamp(ev.timestamp)}</td>
                    <td className="py-2.5 pr-3 font-medium text-slate-200">{ev.agent_name || ev.agent_id}</td>
                    <td className="py-2.5 pr-3 font-mono text-sky-300">{ev.tool}.{ev.action}</td>
                    <td className="py-2.5 pr-3 font-mono text-slate-300">{ev.resource}</td>
                    <td className="py-2.5 pr-3"><RiskPill score={ev.risk_score} /></td>
                    <td className="py-2.5 pr-3"><DecisionBadge decision={ev.decision} /></td>
                    <td className="py-2.5 text-slate-400 font-mono">{ev.execution_status}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}

function StatCard({ icon, label, value, sub }: { icon: React.ReactNode; label: string; value: number; sub: string }) {
  return (
    <div className="bg-slate-900 border border-slate-800 rounded-xl p-4">
      <div className="flex items-center justify-between text-xs text-slate-400">
        <span>{label}</span>
        {icon}
      </div>
      <div className="text-2xl font-bold text-white mt-2 tabular-nums">{value}</div>
      <div className="text-[11px] text-slate-500 mt-1">{sub}</div>
    </div>
  );
}
