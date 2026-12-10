import { useEffect, useState } from 'react';
import { Activity, Search, RefreshCw, Radio } from 'lucide-react';
import { api } from '../api';
import type { Agent, AuditEvent } from '../types';
import { DecisionBadge, RiskPill, formatTimestamp } from '../components/Badges';

export function ActivityPage({ liveEvents }: { liveEvents: AuditEvent[] }) {
  const [events, setEvents] = useState<AuditEvent[]>([]);
  const [agents, setAgents] = useState<Agent[]>([]);
  const [agentFilter, setAgentFilter] = useState('');
  const [decisionFilter, setDecisionFilter] = useState('');
  const [toolFilter, setToolFilter] = useState('');
  const [search, setSearch] = useState('');
  const [loading, setLoading] = useState(false);

  async function load() {
    setLoading(true);
    try {
      const [act, ags] = await Promise.all([
        api.listActivity({
          agent_id: agentFilter || undefined,
          decision: decisionFilter || undefined,
          tool: toolFilter || undefined,
          q: search || undefined,
        }),
        api.listAgents(),
      ]);
      setEvents(act.events || []);
      setAgents(ags.agents || []);
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    void load();
  }, [agentFilter, decisionFilter, toolFilter]);

  useEffect(() => {
    if (liveEvents.length > 0 && !agentFilter && !decisionFilter && !toolFilter && !search) {
      setEvents((prev) => {
        const seen = new Set(prev.map((e) => e.event_id));
        const merged = [...liveEvents.filter((e) => !seen.has(e.event_id)), ...prev];
        return merged.slice(0, 250);
      });
    }
  }, [liveEvents]);

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h2 className="text-2xl font-bold text-white flex items-center gap-2.5">
            <Activity className="w-6 h-6 text-sky-400" /> Live Activity Monitor
          </h2>
          <p className="text-sm text-slate-400 mt-1">
            Real-time Server-Sent Events stream of every agent-to-tool evaluation, decision, and execution outcome.
          </p>
        </div>
        <div className="inline-flex items-center gap-2 text-xs text-emerald-300 bg-emerald-500/10 border border-emerald-500/30 rounded-full px-3 py-1">
          <Radio className="w-3.5 h-3.5 animate-pulse" /> SSE Stream Active
        </div>
      </div>

      <div className="bg-slate-900 border border-slate-800 rounded-xl p-4 grid grid-cols-1 md:grid-cols-5 gap-3">
        <div className="md:col-span-2 relative">
          <Search className="w-4 h-4 text-slate-500 absolute left-3 top-2.5" />
          <input
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            onKeyDown={(e) => e.key === 'Enter' && void load()}
            placeholder="Search resource, reason, user, tool..."
            className="w-full rounded-lg bg-slate-950 border border-slate-700 pl-9 pr-3 py-2 text-xs text-slate-100"
          />
        </div>
        <select value={agentFilter} onChange={(e) => setAgentFilter(e.target.value)} className="rounded-lg bg-slate-950 border border-slate-700 px-3 py-2 text-xs text-slate-100">
          <option value="">All Agents</option>
          {agents.map((a) => (
            <option key={a.id} value={a.id}>{a.name}</option>
          ))}
        </select>
        <select value={decisionFilter} onChange={(e) => setDecisionFilter(e.target.value)} className="rounded-lg bg-slate-950 border border-slate-700 px-3 py-2 text-xs text-slate-100">
          <option value="">All Decisions</option>
          <option value="ALLOW">ALLOW</option>
          <option value="REQUIRE_APPROVAL">REQUIRE_APPROVAL</option>
          <option value="DENY">DENY</option>
        </select>
        <div className="flex gap-2">
          <select value={toolFilter} onChange={(e) => setToolFilter(e.target.value)} className="flex-1 rounded-lg bg-slate-950 border border-slate-700 px-3 py-2 text-xs text-slate-100">
            <option value="">All Tools</option>
            <option value="FILE_MANAGER">FILE_MANAGER</option>
            <option value="CUSTOMER_DATABASE">CUSTOMER_DATABASE</option>
            <option value="EMAIL_SENDER">EMAIL_SENDER</option>
            <option value="CRM_MANAGER">CRM_MANAGER</option>
          </select>
          <button onClick={() => void load()} className="rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 px-3 py-2 text-xs text-slate-200 cursor-pointer">
            <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
          </button>
        </div>
      </div>

      <div className="bg-slate-900 border border-slate-800 rounded-xl overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="bg-slate-950/60 text-slate-400 border-b border-slate-800">
              <tr>
                <th className="py-3 px-4">Timestamp</th>
                <th className="py-3 px-3">Agent / User</th>
                <th className="py-3 px-3">Tool · Action</th>
                <th className="py-3 px-3">Resource</th>
                <th className="py-3 px-3">Risk</th>
                <th className="py-3 px-3">Decision</th>
                <th className="py-3 px-3">Outcome</th>
                <th className="py-3 px-4">Policy & Risk Explanation</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70">
              {events.length === 0 ? (
                <tr>
                  <td colSpan={8} className="py-10 text-center text-slate-500">
                    No matching activity events found.
                  </td>
                </tr>
              ) : (
                events.map((ev) => (
                  <tr key={ev.event_id} className="hover:bg-slate-800/30 align-top">
                    <td className="py-3 px-4 text-slate-400 whitespace-nowrap">{formatTimestamp(ev.timestamp)}</td>
                    <td className="py-3 px-3">
                      <div className="font-semibold text-slate-200">{ev.agent_name || ev.agent_id}</div>
                      <div className="text-[11px] text-slate-500">{ev.user_email || ev.user_id}</div>
                    </td>
                    <td className="py-3 px-3 font-mono text-sky-300 whitespace-nowrap">{ev.tool}.{ev.action}</td>
                    <td className="py-3 px-3 font-mono text-slate-300">{ev.resource}</td>
                    <td className="py-3 px-3 whitespace-nowrap"><RiskPill score={ev.risk_score} /></td>
                    <td className="py-3 px-3 whitespace-nowrap"><DecisionBadge decision={ev.decision} /></td>
                    <td className="py-3 px-3 font-mono text-slate-300 whitespace-nowrap">{ev.execution_status}</td>
                    <td className="py-3 px-4 text-slate-300 max-w-md">
                      <div>{ev.decision_reason}</div>
                      {ev.redacted_payload_summary && (
                        <div className="mt-1 text-[11px] font-mono text-slate-500 truncate">Args: {ev.redacted_payload_summary}</div>
                      )}
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
