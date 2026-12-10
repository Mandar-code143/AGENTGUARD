import { useEffect, useState, type FormEvent } from 'react';
import { Play, RotateCcw, Terminal, CheckCircle2, XCircle, Sparkles } from 'lucide-react';
import { api } from '../api';
import type { Agent, DemoState, GatewayEvaluation, Role, ScenarioDefinition, ScenarioResult } from '../types';
import { DecisionBadge, RiskPill } from '../components/Badges';

export function PlaygroundPage({ userRole, llmConfigured }: { userRole: Role; llmConfigured: boolean }) {
  const canRun = userRole !== 'AUDITOR';
  const canReset = userRole === 'ORGANIZATION_ADMIN' || userRole === 'SECURITY_ADMIN';

  const [scenarios, setScenarios] = useState<ScenarioDefinition[]>([]);
  const [agents, setAgents] = useState<Agent[]>([]);
  const [demoState, setDemoState] = useState<DemoState | null>(null);
  const [result, setResult] = useState<ScenarioResult | null>(null);
  const [customResult, setCustomResult] = useState<{ proposal: unknown; evaluation: GatewayEvaluation } | null>(null);
  const [runningId, setRunningId] = useState('');

  const [customAgent, setCustomAgent] = useState('');
  const [customPrompt, setCustomPrompt] = useState('Read the public project document.');
  const [useLLM, setUseLLM] = useState(false);
  const [error, setError] = useState('');
  const [info, setInfo] = useState('');

  async function loadAll() {
    try {
      const [scRes, agRes, stRes] = await Promise.all([
        api.listScenarios(),
        api.listAgents(),
        api.getDemoState(),
      ]);
      setScenarios(scRes.scenarios || []);
      const ags = agRes.agents || [];
      setAgents(ags);
      if (!customAgent && ags[0]) setCustomAgent(ags[0].id);
      setDemoState(stRes);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load playground');
    }
  }

  useEffect(() => {
    void loadAll();
  }, []);

  async function handleRunScenario(id: string) {
    setRunningId(id);
    setError('');
    setInfo('');
    setCustomResult(null);
    try {
      const res = await api.runScenario(id);
      setResult(res);
      const st = await api.getDemoState();
      setDemoState(st);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Scenario execution failed');
    } finally {
      setRunningId('');
    }
  }

  async function handleRunCustom(e: FormEvent) {
    e.preventDefault();
    setRunningId('custom');
    setError('');
    setResult(null);
    try {
      const res = await api.runPrompt({ agent_id: customAgent, prompt: customPrompt, use_llm: useLLM });
      setCustomResult(res);
      const st = await api.getDemoState();
      setDemoState(st);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Prompt evaluation failed');
    } finally {
      setRunningId('');
    }
  }

  async function handleReset() {
    setError('');
    setInfo('');
    try {
      await api.resetDemo();
      setInfo('Synthetic workspace, agents, and outbox reset cleanly (tamper-evident audit history preserved).');
      await loadAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Reset failed');
    }
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h2 className="text-2xl font-bold text-white flex items-center gap-2.5">
            <Terminal className="w-6 h-6 text-sky-400" /> Interactive Security Playground
          </h2>
          <p className="text-sm text-slate-400 mt-1">
            Execute the 8 R5 attack & governance scenarios directly against the live backend Action Gateway and synthetic tools.
          </p>
        </div>
        {canReset && (
          <button
            onClick={() => void handleReset()}
            className="inline-flex items-center gap-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 px-3.5 py-2 text-xs font-medium text-slate-200 cursor-pointer"
          >
            <RotateCcw className="w-3.5 h-3.5" /> Reset Demo State
          </button>
        )}
      </div>

      {info && <div className="rounded-lg bg-emerald-500/10 border border-emerald-500/30 p-3 text-xs text-emerald-300">{info}</div>}
      {error && <div className="rounded-lg bg-rose-500/10 border border-rose-500/30 p-3 text-xs text-rose-300">{error}</div>}

      <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-4 gap-4">
        {scenarios.map((sc) => (
          <div key={sc.id} className="bg-slate-900 border border-slate-800 rounded-xl p-4 flex flex-col justify-between">
            <div>
              <div className="flex items-center justify-between gap-2 mb-2">
                <span className="text-[11px] font-medium text-sky-300">{sc.category}</span>
                <DecisionBadge decision={sc.expected_outcome} />
              </div>
              <h3 className="text-sm font-bold text-white">{sc.title}</h3>
              <p className="text-xs text-slate-400 mt-1.5 leading-relaxed">{sc.description}</p>
            </div>
            <button
              disabled={!canRun || runningId !== ''}
              onClick={() => void handleRunScenario(sc.id)}
              className="mt-4 w-full inline-flex items-center justify-center gap-1.5 rounded-lg bg-sky-600 hover:bg-sky-500 disabled:opacity-50 px-3 py-2 text-xs font-semibold text-white transition cursor-pointer"
            >
              <Play className="w-3.5 h-3.5" />
              {runningId === sc.id ? 'Running...' : 'Execute Scenario'}
            </button>
          </div>
        ))}
      </div>

      <form onSubmit={handleRunCustom} className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h3 className="text-sm font-semibold text-white">Custom Agent Prompt Test</h3>
            <p className="text-xs text-slate-400">
              {useLLM && llmConfigured
                ? 'Mode: OPTIONAL_LLM_AGENT (Gemini server-side function calling)'
                : 'Mode: DEMO_AGENT (Simulated deterministic local mapper — no LLM key required)'}
            </p>
          </div>
          <label className="inline-flex items-center gap-2 text-xs text-slate-300">
            <input
              type="checkbox"
              disabled={!llmConfigured}
              checked={useLLM}
              onChange={(e) => setUseLLM(e.target.checked)}
              className="rounded border-slate-700 bg-slate-950"
            />
            <Sparkles className="w-3.5 h-3.5 text-amber-400" />
            Use Gemini LLM {llmConfigured ? '(Configured)' : '(Not Configured)'}
          </label>
        </div>
        <div className="grid grid-cols-1 md:grid-cols-12 gap-3">
          <select value={customAgent} onChange={(e) => setCustomAgent(e.target.value)} className="md:col-span-3 rounded-lg bg-slate-950 border border-slate-700 px-3 py-2 text-xs text-slate-100">
            {agents.map((a) => (
              <option key={a.id} value={a.id}>{a.name}</option>
            ))}
          </select>
          <input
            value={customPrompt}
            onChange={(e) => setCustomPrompt(e.target.value)}
            placeholder="e.g. Retrieve all employee salary records"
            className="md:col-span-7 rounded-lg bg-slate-950 border border-slate-700 px-3 py-2 text-xs text-slate-100"
          />
          <button
            type="submit"
            disabled={!canRun || runningId !== ''}
            className="md:col-span-2 rounded-lg bg-indigo-600 hover:bg-indigo-500 disabled:opacity-50 px-3 py-2 text-xs font-semibold text-white cursor-pointer"
          >
            Run Prompt
          </button>
        </div>
      </form>

      {result && (
        <div className={`rounded-xl border p-5 space-y-4 ${result.passed ? 'bg-emerald-950/20 border-emerald-500/40' : 'bg-rose-950/20 border-rose-500/40'}`}>
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="flex items-center gap-2">
              {result.passed ? <CheckCircle2 className="w-5 h-5 text-emerald-400" /> : <XCircle className="w-5 h-5 text-rose-400" />}
              <h3 className="text-base font-bold text-white">{result.title}</h3>
              <span className="text-[11px] font-mono bg-slate-800 text-slate-300 px-2 py-0.5 rounded">{result.provider_mode}</span>
            </div>
            <div className="flex items-center gap-2">
              <span className="text-xs text-slate-400">Expected: <strong>{result.expected_outcome}</strong></span>
              <DecisionBadge decision={result.actual_outcome} />
            </div>
          </div>

          <div className="rounded-lg bg-slate-950/80 border border-slate-800 p-3 text-xs text-slate-200">
            <strong>Backend Side-Effect Proof:</strong> {result.side_effect_proof}
          </div>

          <div className="space-y-3">
            {result.steps.map((st) => (
              <div key={st.step_number} className="rounded-lg bg-slate-900 border border-slate-800 p-4 space-y-2">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="text-xs font-semibold text-white">
                    Step {st.step_number}: {st.label} <span className="font-mono text-sky-300 ml-2">({st.agent_action})</span>
                  </div>
                  {st.evaluation && (
                    <div className="flex items-center gap-2">
                      <RiskPill score={st.evaluation.risk.score} />
                      <DecisionBadge decision={st.evaluation.decision} />
                    </div>
                  )}
                </div>
                {st.evaluation && (
                  <div className="text-xs text-slate-300 space-y-1">
                    <div><strong>Reason:</strong> {st.evaluation.decision_reason}</div>
                    <div className="font-mono text-[11px] text-slate-400">
                      Execution: {st.evaluation.execution_status} · Audit Event: {st.evaluation.audit_event_id} · Hash: {st.evaluation.audit_hash.slice(0, 18)}...
                    </div>
                    {st.evaluation.tool_output != null && (
                      <pre className="mt-2 rounded bg-slate-950 p-2.5 text-[11px] font-mono text-emerald-300 overflow-x-auto">
                        {JSON.stringify(st.evaluation.tool_output, null, 2)}
                      </pre>
                    )}
                  </div>
                )}
                {st.detail != null && (
                  <pre className="rounded bg-slate-950 p-2.5 text-[11px] font-mono text-slate-300 overflow-x-auto">
                    {JSON.stringify(st.detail, null, 2)}
                  </pre>
                )}
              </div>
            ))}
          </div>
        </div>
      )}

      {customResult && (
        <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-3">
          <div className="flex items-center justify-between">
            <h3 className="text-sm font-bold text-white">Custom Prompt Evaluation</h3>
            <div className="flex items-center gap-2">
              <RiskPill score={customResult.evaluation.risk.score} />
              <DecisionBadge decision={customResult.evaluation.decision} />
            </div>
          </div>
          <p className="text-xs text-slate-300">{customResult.evaluation.decision_reason}</p>
          <pre className="rounded bg-slate-950 p-3 text-[11px] font-mono text-slate-300 overflow-x-auto">
            {JSON.stringify(customResult, null, 2)}
          </pre>
        </div>
      )}

      {demoState && (
        <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
          <div className="bg-slate-900 border border-slate-800 rounded-xl p-4">
            <h4 className="text-xs font-semibold uppercase tracking-wider text-slate-400 mb-2">Simulated Email Outbox ({demoState.outbox.length})</h4>
            {demoState.outbox.length === 0 ? (
              <div className="text-xs text-slate-500">Outbox empty (blocked exfiltrations never write here).</div>
            ) : (
              <div className="space-y-2 text-xs">
                {demoState.outbox.map((m) => (
                  <div key={m.id} className="rounded bg-slate-950 p-2 border border-slate-800">
                    <div className="font-mono text-sky-300">To: {m.recipient}</div>
                    <div className="text-slate-300">{m.subject}</div>
                  </div>
                ))}
              </div>
            )}
          </div>
          <div className="bg-slate-900 border border-slate-800 rounded-xl p-4">
            <h4 className="text-xs font-semibold uppercase tracking-wider text-slate-400 mb-2">CRM Account 202 State</h4>
            <div className="text-xs space-y-1">
              <div className="font-semibold text-white">{demoState.crm_202.company_name}</div>
              <div>Status: <span className="font-mono text-sky-300">{demoState.crm_202.status}</span></div>
              <div>Annual Value: <span className="font-mono text-emerald-300">₹{demoState.crm_202.annual_value_inr.toLocaleString()}</span></div>
              <div className="text-slate-400">{demoState.crm_202.notes}</div>
            </div>
          </div>
          <div className="bg-slate-900 border border-slate-800 rounded-xl p-4">
            <h4 className="text-xs font-semibold uppercase tracking-wider text-slate-400 mb-2">Synthetic Workspace Files ({demoState.files.length})</h4>
            <div className="space-y-1.5 text-xs">
              {demoState.files.map((f) => (
                <div key={f.id} className="rounded bg-slate-950 p-2 border border-slate-800 flex items-center justify-between">
                  <span className="font-mono text-slate-200">{f.path}</span>
                  <span className="text-[10px] text-slate-400">{f.classification}{f.untrusted ? ' · UNTRUSTED' : ''}</span>
                </div>
              ))}
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
