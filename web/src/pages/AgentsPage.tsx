import { useEffect, useState, type FormEvent } from 'react';
import { Bot, Plus, PauseCircle, PlayCircle, Shield } from 'lucide-react';
import { api } from '../api';
import type { Agent, AgentPermission, AuditEvent, Role } from '../types';
import { DecisionBadge, StatusBadge, formatTimestamp } from '../components/Badges';

export function AgentsPage({ userRole }: { userRole: Role }) {
  const canManage = userRole === 'ORGANIZATION_ADMIN' || userRole === 'SECURITY_ADMIN';
  const [agents, setAgents] = useState<Agent[]>([]);
  const [selected, setSelected] = useState<{ agent: Agent; permissions: AgentPermission[]; activity: AuditEvent[] } | null>(null);
  const [showCreate, setShowCreate] = useState(false);
  const [name, setName] = useState('');
  const [desc, setDesc] = useState('');
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);

  async function loadAgents(selectId?: string) {
    try {
      const res = await api.listAgents();
      const list = res.agents || [];
      setAgents(list);
      const id = selectId || selected?.agent.id || list[0]?.id;
      if (id) {
        const detail = await api.getAgent(id);
        setSelected(detail);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load agents');
    }
  }

  useEffect(() => {
    void loadAgents();
  }, []);

  async function handleSelect(id: string) {
    try {
      const detail = await api.getAgent(id);
      setSelected(detail);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load agent detail');
    }
  }

  async function handleCreate(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError('');
    try {
      const res = await api.createAgent({ name, description: desc, owner_user_id: '', assigned_policies: [] });
      setShowCreate(false);
      setName('');
      setDesc('');
      await loadAgents(res.agent.id);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to create agent');
    } finally {
      setBusy(false);
    }
  }

  async function handleToggleStatus(agent: Agent) {
    setBusy(true);
    setError('');
    try {
      if (agent.status === 'ACTIVE') {
        await api.suspendAgent(agent.id);
      } else {
        await api.activateAgent(agent.id);
      }
      await loadAgents(agent.id);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to update agent status');
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h2 className="text-2xl font-bold text-white">Agent Registry & Kill Switch</h2>
          <p className="text-sm text-slate-400 mt-1">
            Register AI assistants, inspect assigned permissions and activity, or immediately suspend compromised agents.
          </p>
        </div>
        {canManage && (
          <button
            onClick={() => setShowCreate(!showCreate)}
            className="inline-flex items-center gap-1.5 rounded-lg bg-sky-600 hover:bg-sky-500 px-3.5 py-2 text-xs font-semibold text-white transition cursor-pointer"
          >
            <Plus className="w-4 h-4" />
            Register Agent
          </button>
        )}
      </div>

      {error && <div className="rounded-lg bg-rose-500/10 border border-rose-500/30 p-3 text-xs text-rose-300">{error}</div>}

      {showCreate && canManage && (
        <form onSubmit={handleCreate} className="bg-slate-900 border border-slate-700 rounded-xl p-5 grid grid-cols-1 md:grid-cols-3 gap-4 items-end">
          <div>
            <label className="block text-xs font-medium text-slate-300 mb-1">Agent Name</label>
            <input
              required
              value={name}
              onChange={(e) => setName(e.target.value)}
              placeholder="e.g. Compliance Audit Assistant"
              className="w-full rounded-lg bg-slate-950 border border-slate-700 px-3 py-2 text-sm text-slate-100"
            />
          </div>
          <div>
            <label className="block text-xs font-medium text-slate-300 mb-1">Purpose / Description</label>
            <input
              value={desc}
              onChange={(e) => setDesc(e.target.value)}
              placeholder="Default-deny until explicit policies are granted"
              className="w-full rounded-lg bg-slate-950 border border-slate-700 px-3 py-2 text-sm text-slate-100"
            />
          </div>
          <div className="flex gap-2">
            <button type="submit" disabled={busy} className="rounded-lg bg-sky-600 hover:bg-sky-500 px-4 py-2 text-xs font-semibold text-white cursor-pointer">
              Save Agent
            </button>
            <button type="button" onClick={() => setShowCreate(false)} className="rounded-lg bg-slate-800 px-4 py-2 text-xs text-slate-300 cursor-pointer">
              Cancel
            </button>
          </div>
        </form>
      )}

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
        <div className="lg:col-span-5 space-y-3">
          {agents.map((ag) => (
            <div
              key={ag.id}
              onClick={() => void handleSelect(ag.id)}
              className={`rounded-xl border p-4 cursor-pointer transition ${
                selected?.agent.id === ag.id
                  ? 'bg-slate-900 border-sky-500/60'
                  : 'bg-slate-900/60 border-slate-800 hover:border-slate-700'
              }`}
            >
              <div className="flex items-start justify-between gap-2">
                <div className="flex items-center gap-2.5">
                  <div className="p-2 rounded-lg bg-slate-800 text-sky-300">
                    <Bot className="w-4 h-4" />
                  </div>
                  <div>
                    <div className="text-sm font-semibold text-white">{ag.name}</div>
                    <div className="text-[11px] font-mono text-slate-400">{ag.id}</div>
                  </div>
                </div>
                <StatusBadge status={ag.status} />
              </div>
              <p className="text-xs text-slate-400 mt-2.5 line-clamp-2">{ag.description}</p>
              <div className="flex items-center justify-between text-[11px] text-slate-500 mt-3 pt-2 border-t border-slate-800/70">
                <span>Owner: {ag.owner_name || ag.owner_user_id}</span>
                <span>Last active: {formatTimestamp(ag.last_activity_at)}</span>
              </div>
            </div>
          ))}
        </div>

        <div className="lg:col-span-7">
          {selected ? (
            <div className="bg-slate-900 border border-slate-800 rounded-xl p-6 space-y-6">
              <div className="flex flex-wrap items-start justify-between gap-4">
                <div>
                  <div className="flex items-center gap-2.5">
                    <h3 className="text-lg font-bold text-white">{selected.agent.name}</h3>
                    <StatusBadge status={selected.agent.status} />
                  </div>
                  <p className="text-xs text-slate-400 mt-1">{selected.agent.description}</p>
                  <div className="text-[11px] font-mono text-slate-500 mt-1">
                    ID: {selected.agent.id} · Org: {selected.agent.org_id} · Created {formatTimestamp(selected.agent.created_at)}
                  </div>
                </div>
                {canManage && (
                  <button
                    disabled={busy}
                    onClick={() => void handleToggleStatus(selected.agent)}
                    className={`inline-flex items-center gap-1.5 rounded-lg px-3.5 py-2 text-xs font-semibold transition cursor-pointer ${
                      selected.agent.status === 'ACTIVE'
                        ? 'bg-rose-600/90 hover:bg-rose-500 text-white'
                        : 'bg-emerald-600 hover:bg-emerald-500 text-white'
                    }`}
                  >
                    {selected.agent.status === 'ACTIVE' ? (
                      <>
                        <PauseCircle className="w-4 h-4" /> Suspend Agent (Kill Switch)
                      </>
                    ) : (
                      <>
                        <PlayCircle className="w-4 h-4" /> Reactivate Agent
                      </>
                    )}
                  </button>
                )}
              </div>

              <div>
                <h4 className="text-xs font-semibold uppercase tracking-wider text-slate-400 mb-2 flex items-center gap-1.5">
                  <Shield className="w-3.5 h-3.5 text-sky-400" /> Scoped Agent Permissions
                </h4>
                {selected.permissions.length === 0 ? (
                  <div className="text-xs text-slate-500 rounded-lg border border-dashed border-slate-800 p-3">
                    No direct permissions assigned (Default-Deny applies to all tools).
                  </div>
                ) : (
                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
                    {selected.permissions.map((p) => (
                      <div key={p.id} className="rounded-lg bg-slate-950 border border-slate-800 px-3 py-2 flex items-center justify-between text-xs">
                        <div>
                          <div className="font-mono text-sky-300">{p.tool}.{p.operation}</div>
                          <div className="font-mono text-[11px] text-slate-400">{p.resource_key}</div>
                        </div>
                        <DecisionBadge decision={p.effect} />
                      </div>
                    ))}
                  </div>
                )}
              </div>

              <div>
                <h4 className="text-xs font-semibold uppercase tracking-wider text-slate-400 mb-2">Recent Activity</h4>
                {selected.activity.length === 0 ? (
                  <div className="text-xs text-slate-500 rounded-lg border border-dashed border-slate-800 p-3">
                    No actions recorded for this agent yet.
                  </div>
                ) : (
                  <div className="space-y-2 max-h-64 overflow-y-auto pr-1">
                    {selected.activity.map((ev) => (
                      <div key={ev.event_id} className="rounded-lg bg-slate-950 border border-slate-800 p-2.5 text-xs flex items-center justify-between gap-3">
                        <div className="min-w-0">
                          <div className="font-mono text-slate-200 truncate">{ev.tool}.{ev.action} → {ev.resource}</div>
                          <div className="text-[11px] text-slate-500 truncate">{ev.decision_reason}</div>
                        </div>
                        <div className="flex items-center gap-2 shrink-0">
                          <DecisionBadge decision={ev.decision} />
                        </div>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            </div>
          ) : (
            <div className="bg-slate-900 border border-slate-800 rounded-xl p-10 text-center text-sm text-slate-500">
              Select an agent to inspect its permissions and activity.
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
