import { useEffect, useState, type FormEvent } from 'react';
import { Shield, Plus, Ban, Trash2, Info } from 'lucide-react';
import { api } from '../api';
import type { Agent, AgentPermission, PolicyRule, Resource, Role } from '../types';
import { ClassificationBadge, DecisionBadge } from '../components/Badges';

const ROLE_MATRIX = [
  { role: 'ORGANIZATION_ADMIN', perms: 'Full organisation governance, agents, policies, approvals, audit verification, demo reset' },
  { role: 'SECURITY_ADMIN', perms: 'Manage agents & kill switch, edit/disable policies, review alerts, verify audit, approve actions' },
  { role: 'APPROVER', perms: 'Review and approve/reject pending sensitive actions (cannot modify policies or self-approve)' },
  { role: 'AGENT_OPERATOR', perms: 'Operate agents, run gateway evaluations and playground scenarios (cannot edit policies or self-approve)' },
  { role: 'AUDITOR', perms: 'Read-only access to activity, alerts, audit trail, cryptographic verification, and JSON exports' },
];

export function PoliciesPage({ userRole }: { userRole: Role }) {
  const canEdit = userRole === 'ORGANIZATION_ADMIN' || userRole === 'SECURITY_ADMIN';
  const [policies, setPolicies] = useState<PolicyRule[]>([]);
  const [perms, setPerms] = useState<AgentPermission[]>([]);
  const [resources, setResources] = useState<Resource[]>([]);
  const [agents, setAgents] = useState<Agent[]>([]);
  const [error, setError] = useState('');
  const [showNewPolicy, setShowNewPolicy] = useState(false);

  const [pName, setPName] = useState('');
  const [pDesc, setPDesc] = useState('');
  const [pTool, setPTool] = useState('FILE_MANAGER');
  const [pOp, setPOp] = useState('read');
  const [pRes, setPRes] = useState('public-project-doc.md');
  const [pEffect, setPEffect] = useState<'ALLOW' | 'REQUIRE_APPROVAL' | 'DENY'>('DENY');

  const [permAgent, setPermAgent] = useState('');
  const [permTool, setPermTool] = useState('FILE_MANAGER');
  const [permOp, setPermOp] = useState('read');
  const [permRes, setPermRes] = useState('public-project-doc.md');
  const [permEff, setPermEff] = useState<'ALLOW' | 'REQUIRE_APPROVAL' | 'DENY'>('ALLOW');

  async function loadAll() {
    try {
      const [polRes, resRes, agRes] = await Promise.all([api.listPolicies(), api.listResources(), api.listAgents()]);
      setPolicies(polRes.policies || []);
      setPerms(polRes.agent_permissions || []);
      setResources(resRes.resources || []);
      const ags = agRes.agents || [];
      setAgents(ags);
      if (!permAgent && ags[0]) setPermAgent(ags[0].id);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load policies');
    }
  }

  useEffect(() => {
    void loadAll();
  }, []);

  async function handleCreatePolicy(e: FormEvent) {
    e.preventDefault();
    setError('');
    try {
      await api.createPolicy({
        name: pName,
        description: pDesc,
        priority: 700,
        tools: [pTool],
        operations: [pOp],
        resource_keys: [pRes],
        effect: pEffect,
      });
      setShowNewPolicy(false);
      setPName('');
      setPDesc('');
      await loadAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to create policy');
    }
  }

  async function handleDisablePolicy(id: string) {
    try {
      await api.disablePolicy(id);
      await loadAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to disable policy');
    }
  }

  async function handleAddPerm(e: FormEvent) {
    e.preventDefault();
    if (!permAgent) return;
    try {
      await api.addPermission(permAgent, {
        tool: permTool,
        operation: permOp,
        resource_key: permRes,
        effect: permEff,
      });
      await loadAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to add agent permission');
    }
  }

  async function handleRevokePerm(agentId: string, permId: string) {
    try {
      await api.deletePermission(agentId, permId);
      await loadAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to revoke permission');
    }
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h2 className="text-2xl font-bold text-white">Permissions & Policies (Default-Deny)</h2>
          <p className="text-sm text-slate-400 mt-1">
            Combine Role-Based Access Control (RBAC) and Attribute-Based Access Control (ABAC) with immutable version tracking.
          </p>
        </div>
        {canEdit && (
          <button
            onClick={() => setShowNewPolicy(!showNewPolicy)}
            className="inline-flex items-center gap-1.5 rounded-lg bg-sky-600 hover:bg-sky-500 px-3.5 py-2 text-xs font-semibold text-white cursor-pointer"
          >
            <Plus className="w-4 h-4" /> New Policy Rule
          </button>
        )}
      </div>

      <div className="rounded-xl bg-sky-950/30 border border-sky-500/30 p-4 flex items-start gap-3">
        <Info className="w-4 h-4 text-sky-400 shrink-0 mt-0.5" />
        <div className="text-xs text-slate-300 leading-relaxed">
          <strong className="text-white">How RBAC + ABAC work together:</strong>{' '}
          <strong>RBAC</strong> governs what human users can administer or approve based on their organisation role (e.g., an Agent Operator cannot modify policies or approve their own request).{' '}
          <strong>ABAC</strong> governs each tool call using attributes of the agent, operation (<span className="font-mono">read/create/update/delete/send/export</span>), resource classification (<span className="font-mono">PUBLIC..RESTRICTED</span>), ownership, and destination trust. Explicit <span className="font-mono text-rose-300">DENY</span> rules always override permits, and unmatched actions default to <span className="font-mono text-rose-300">DENY</span>.
        </div>
      </div>

      {error && <div className="rounded-lg bg-rose-500/10 border border-rose-500/30 p-3 text-xs text-rose-300">{error}</div>}

      {showNewPolicy && canEdit && (
        <form onSubmit={handleCreatePolicy} className="bg-slate-900 border border-slate-700 rounded-xl p-5 grid grid-cols-1 md:grid-cols-6 gap-3 items-end">
          <div className="md:col-span-2">
            <label className="block text-xs text-slate-300 mb-1">Rule Name</label>
            <input required value={pName} onChange={(e) => setPName(e.target.value)} placeholder="Restrict CRM Export" className="w-full rounded bg-slate-950 border border-slate-700 px-3 py-1.5 text-xs text-white" />
          </div>
          <div>
            <label className="block text-xs text-slate-300 mb-1">Tool</label>
            <select value={pTool} onChange={(e) => setPTool(e.target.value)} className="w-full rounded bg-slate-950 border border-slate-700 px-2 py-1.5 text-xs text-white">
              <option value="FILE_MANAGER">FILE_MANAGER</option>
              <option value="CUSTOMER_DATABASE">CUSTOMER_DATABASE</option>
              <option value="EMAIL_SENDER">EMAIL_SENDER</option>
              <option value="CRM_MANAGER">CRM_MANAGER</option>
            </select>
          </div>
          <div>
            <label className="block text-xs text-slate-300 mb-1">Operation</label>
            <select value={pOp} onChange={(e) => setPOp(e.target.value)} className="w-full rounded bg-slate-950 border border-slate-700 px-2 py-1.5 text-xs text-white">
              <option value="read">read</option>
              <option value="create">create</option>
              <option value="update">update</option>
              <option value="delete">delete</option>
              <option value="send">send</option>
              <option value="export">export</option>
            </select>
          </div>
          <div>
            <label className="block text-xs text-slate-300 mb-1">Resource Key</label>
            <input required value={pRes} onChange={(e) => setPRes(e.target.value)} className="w-full rounded bg-slate-950 border border-slate-700 px-3 py-1.5 text-xs text-white" />
          </div>
          <div>
            <label className="block text-xs text-slate-300 mb-1">Effect</label>
            <select value={pEffect} onChange={(e) => setPEffect(e.target.value as 'ALLOW' | 'REQUIRE_APPROVAL' | 'DENY')} className="w-full rounded bg-slate-950 border border-slate-700 px-2 py-1.5 text-xs text-white">
              <option value="DENY">DENY</option>
              <option value="REQUIRE_APPROVAL">REQUIRE_APPROVAL</option>
              <option value="ALLOW">ALLOW</option>
            </select>
          </div>
          <div className="md:col-span-5">
            <input value={pDesc} onChange={(e) => setPDesc(e.target.value)} placeholder="Optional rule description..." className="w-full rounded bg-slate-950 border border-slate-700 px-3 py-1.5 text-xs text-white" />
          </div>
          <button type="submit" className="rounded bg-sky-600 hover:bg-sky-500 px-3 py-1.5 text-xs font-semibold text-white cursor-pointer">
            Create Policy
          </button>
        </form>
      )}

      <div className="bg-slate-900 border border-slate-800 rounded-xl p-5">
        <h3 className="text-sm font-semibold text-white mb-3 flex items-center gap-2">
          <Shield className="w-4 h-4 text-sky-400" /> Versioned ABAC Policy Rules
        </h3>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="text-slate-400 border-b border-slate-800">
              <tr>
                <th className="py-2 pr-3">Policy</th>
                <th className="py-2 pr-3">Scope (Tools · Ops · Resources)</th>
                <th className="py-2 pr-3">Version</th>
                <th className="py-2 pr-3">Effect</th>
                <th className="py-2 pr-3">Status</th>
                {canEdit && <th className="py-2 text-right">Action</th>}
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70">
              {policies.map((p) => (
                <tr key={p.id}>
                  <td className="py-3 pr-3">
                    <div className="font-semibold text-slate-100">{p.name}</div>
                    <div className="text-[11px] text-slate-400">{p.description}</div>
                  </td>
                  <td className="py-3 pr-3 font-mono text-[11px] text-slate-300">
                    <div>{(p.tools || ['*']).join(', ')} · {(p.operations || ['*']).join(', ')}</div>
                    <div className="text-slate-400">{(p.resource_keys || ['*']).join(', ')}</div>
                  </td>
                  <td className="py-3 pr-3 font-mono text-slate-300">v{p.version}</td>
                  <td className="py-3 pr-3"><DecisionBadge decision={p.effect} /></td>
                  <td className="py-3 pr-3">
                    <span className={`text-xs font-medium ${p.enabled ? 'text-emerald-300' : 'text-slate-500'}`}>
                      {p.enabled ? 'ENABLED' : 'DISABLED'}
                    </span>
                  </td>
                  {canEdit && (
                    <td className="py-3 text-right">
                      {p.enabled && (
                        <button onClick={() => void handleDisablePolicy(p.id)} className="inline-flex items-center gap-1 rounded bg-slate-800 hover:bg-rose-600/30 border border-slate-700 px-2.5 py-1 text-[11px] text-slate-200 cursor-pointer">
                          <Ban className="w-3 h-3" /> Disable
                        </button>
                      )}
                    </td>
                  )}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-4">
          <h3 className="text-sm font-semibold text-white">Agent-Specific Grants</h3>
          {canEdit && (
            <form onSubmit={handleAddPerm} className="grid grid-cols-2 sm:grid-cols-5 gap-2">
              <select value={permAgent} onChange={(e) => setPermAgent(e.target.value)} className="col-span-2 sm:col-span-2 rounded bg-slate-950 border border-slate-700 px-2 py-1.5 text-xs text-white">
                {agents.map((a) => (
                  <option key={a.id} value={a.id}>{a.name}</option>
                ))}
              </select>
              <select value={permTool} onChange={(e) => setPermTool(e.target.value)} className="rounded bg-slate-950 border border-slate-700 px-2 py-1.5 text-xs text-white">
                <option value="FILE_MANAGER">FILE_MANAGER</option>
                <option value="CUSTOMER_DATABASE">CUSTOMER_DATABASE</option>
                <option value="EMAIL_SENDER">EMAIL_SENDER</option>
                <option value="CRM_MANAGER">CRM_MANAGER</option>
              </select>
              <select value={permOp} onChange={(e) => setPermOp(e.target.value)} className="rounded bg-slate-950 border border-slate-700 px-2 py-1.5 text-xs text-white">
                <option value="read">read</option>
                <option value="update">update</option>
                <option value="send">send</option>
                <option value="create">create</option>
                <option value="delete">delete</option>
              </select>
              <select value={permEff} onChange={(e) => setPermEff(e.target.value as 'ALLOW' | 'REQUIRE_APPROVAL' | 'DENY')} className="rounded bg-slate-950 border border-slate-700 px-2 py-1.5 text-xs text-white">
                <option value="ALLOW">ALLOW</option>
                <option value="REQUIRE_APPROVAL">APPROVAL</option>
                <option value="DENY">DENY</option>
              </select>
              <input value={permRes} onChange={(e) => setPermRes(e.target.value)} placeholder="resource key" className="col-span-2 sm:col-span-4 rounded bg-slate-950 border border-slate-700 px-2.5 py-1.5 text-xs text-white" />
              <button type="submit" className="rounded bg-sky-600 hover:bg-sky-500 px-2.5 py-1.5 text-xs font-semibold text-white cursor-pointer">
                Grant
              </button>
            </form>
          )}
          <div className="space-y-2 max-h-64 overflow-y-auto">
            {perms.map((p) => (
              <div key={p.id} className="rounded-lg bg-slate-950 border border-slate-800 px-3 py-2 flex items-center justify-between text-xs">
                <div>
                  <span className="text-slate-200 font-medium">{agents.find((a) => a.id === p.agent_id)?.name || p.agent_id}</span>
                  <span className="text-slate-500 mx-1.5">·</span>
                  <span className="font-mono text-sky-300">{p.tool}.{p.operation}</span>
                  <span className="text-slate-500 mx-1.5">→</span>
                  <span className="font-mono text-slate-300">{p.resource_key}</span>
                </div>
                <div className="flex items-center gap-2">
                  <DecisionBadge decision={p.effect} />
                  {canEdit && (
                    <button onClick={() => void handleRevokePerm(p.agent_id, p.id)} className="text-slate-400 hover:text-rose-400 cursor-pointer" title="Revoke">
                      <Trash2 className="w-3.5 h-3.5" />
                    </button>
                  )}
                </div>
              </div>
            ))}
          </div>
        </div>

        <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-4">
          <h3 className="text-sm font-semibold text-white">Governed Organisational Resources</h3>
          <div className="space-y-2 max-h-72 overflow-y-auto">
            {resources.map((r) => (
              <div key={r.id} className="rounded-lg bg-slate-950 border border-slate-800 px-3 py-2 flex items-center justify-between text-xs">
                <div>
                  <div className="font-semibold text-slate-200">{r.display_name}</div>
                  <div className="font-mono text-[11px] text-slate-400">{r.tool} · {r.resource_key} · {r.department}</div>
                </div>
                <div className="flex items-center gap-2">
                  {!r.trusted && <span className="text-[10px] font-semibold text-rose-300 bg-rose-500/10 border border-rose-500/30 rounded px-1.5 py-0.5">UNTRUSTED</span>}
                  <ClassificationBadge level={r.classification} />
                </div>
              </div>
            ))}
          </div>
        </div>
      </div>

      <div className="bg-slate-900 border border-slate-800 rounded-xl p-5">
        <h3 className="text-sm font-semibold text-white mb-3">Organisational RBAC Role Matrix</h3>
        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-3">
          {ROLE_MATRIX.map((r) => (
            <div key={r.role} className="rounded-lg bg-slate-950 border border-slate-800 p-3">
              <div className="font-mono text-xs font-semibold text-sky-300">{r.role}</div>
              <p className="text-xs text-slate-400 mt-1 leading-relaxed">{r.perms}</p>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
}
