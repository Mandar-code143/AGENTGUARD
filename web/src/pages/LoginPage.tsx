import { useState, type FormEvent } from 'react';
import { ShieldCheck, Lock, Eye, CheckCircle2, KeyRound, ArrowRight } from 'lucide-react';
import { api } from '../api';

interface Props {
  onSuccess: () => void;
}

const DEMO_PERSONAS = [
  { email: 'secops@acme-demo.internal', label: 'Priya Nair — Security Admin (Full Governance)', role: 'SECURITY_ADMIN' },
  { email: 'approver@acme-demo.internal', label: 'Rohan Kapoor — Approver (Approve/Reject Queue)', role: 'APPROVER' },
  { email: 'operator@acme-demo.internal', label: 'Neha Kulkarni — Agent Operator (Cannot Self-Approve)', role: 'AGENT_OPERATOR' },
  { email: 'auditor@acme-demo.internal', label: 'Vikram Rao — Auditor (Read-Only + Verify)', role: 'AUDITOR' },
  { email: 'admin@acme-demo.internal', label: 'Aarav Mehta — Organization Admin', role: 'ORGANIZATION_ADMIN' },
];

export function LoginPage({ onSuccess }: Props) {
  const [mode, setMode] = useState<'demo' | 'password'>('demo');
  const [email, setEmail] = useState(DEMO_PERSONAS[0].email);
  const [password, setPassword] = useState('');
  const [accessCode, setAccessCode] = useState('');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');

  async function handleSubmit(e: FormEvent) {
    e.preventDefault();
    setError('');
    setLoading(true);
    try {
      if (mode === 'demo') {
        await api.login({ email, access_code: accessCode });
      } else {
        await api.login({ email, password });
      }
      onSuccess();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Authentication failed');
    } finally {
      setLoading(false);
    }
  }

  return (
    <div className="min-h-screen bg-slate-950 text-slate-100 flex items-center justify-center p-6">
      <div className="max-w-5xl w-full grid grid-cols-1 lg:grid-cols-12 gap-8 items-stretch">
        <div className="lg:col-span-7 bg-slate-900/80 border border-slate-800 rounded-2xl p-8 flex flex-col justify-between">
          <div>
            <div className="inline-flex items-center gap-2 rounded-full bg-sky-500/10 border border-sky-500/30 px-3 py-1 text-xs font-semibold text-sky-300 mb-6">
              <ShieldCheck className="w-4 h-4" />
              TECHNEX-26 · Problem Statement R5
            </div>
            <h1 className="text-3xl font-bold tracking-tight text-white">AGENTGUARD</h1>
            <p className="text-slate-300 mt-2 text-base leading-relaxed">
              Secure AI Agent Access Control and Activity Monitoring System. Sits between AI assistants and organisational tools to enforce permissions, protect sensitive data, require human approval, and record tamper-evident audit trails.
            </p>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-4 mt-8">
              <div className="rounded-xl bg-slate-950/70 border border-slate-800 p-4">
                <div className="flex items-center gap-2 text-sky-300 font-semibold text-sm">
                  <Lock className="w-4 h-4" /> 1. Defined Permissions
                </div>
                <p className="text-xs text-slate-400 mt-1.5 leading-relaxed">
                  Default-deny RBAC + ABAC policies scope every agent to explicit tools, operations, and resource classifications.
                </p>
              </div>
              <div className="rounded-xl bg-slate-950/70 border border-slate-800 p-4">
                <div className="flex items-center gap-2 text-emerald-300 font-semibold text-sm">
                  <ShieldCheck className="w-4 h-4" /> 2. Sensitive Data Protection
                </div>
                <p className="text-xs text-slate-400 mt-1.5 leading-relaxed">
                  Detects credentials, Indian PAN/Aadhaar PII, and data-lineage exfiltration before external actions execute.
                </p>
              </div>
              <div className="rounded-xl bg-slate-950/70 border border-slate-800 p-4">
                <div className="flex items-center gap-2 text-amber-300 font-semibold text-sm">
                  <CheckCircle2 className="w-4 h-4" /> 3. Human Accountability
                </div>
                <p className="text-xs text-slate-400 mt-1.5 leading-relaxed">
                  High-risk updates pause for single-use, payload-hashed human approval; every decision enters an Ed25519-checkpointed hash chain.
                </p>
              </div>
              <div className="rounded-xl bg-slate-950/70 border border-slate-800 p-4">
                <div className="flex items-center gap-2 text-indigo-300 font-semibold text-sm">
                  <Eye className="w-4 h-4" /> 4. Safe AI Adoption
                </div>
                <p className="text-xs text-slate-400 mt-1.5 leading-relaxed">
                  Agents never hold raw backend credentials; administrators can inspect live activity or engage the kill switch immediately.
                </p>
              </div>
            </div>
          </div>

          <div className="mt-8 pt-5 border-t border-slate-800/80 text-xs text-slate-400 flex flex-wrap items-center justify-between gap-2">
            <span>Demo Organisation: <strong className="text-slate-200">Acme FinServe India (Synthetic)</strong></span>
            <span>Foundation: Pipelock Community (Apache-2.0)</span>
          </div>
        </div>

        <div className="lg:col-span-5 bg-slate-900 border border-slate-800 rounded-2xl p-8 flex flex-col justify-center">
          <div className="flex items-center justify-between mb-6">
            <div>
              <h2 className="text-xl font-semibold text-white">Control Plane Sign In</h2>
              <p className="text-xs text-slate-400 mt-1">Server-verified session with CSRF & RBAC enforcement</p>
            </div>
            <KeyRound className="w-5 h-5 text-sky-400" />
          </div>

          <div className="grid grid-cols-2 gap-1 rounded-lg bg-slate-950 p-1 border border-slate-800 mb-6">
            <button
              type="button"
              onClick={() => { setMode('demo'); setError(''); }}
              className={`rounded-md py-1.5 text-xs font-semibold transition ${mode === 'demo' ? 'bg-sky-600 text-white' : 'text-slate-400 hover:text-slate-200'}`}
            >
              Demo Role Access
            </button>
            <button
              type="button"
              onClick={() => { setMode('password'); setError(''); }}
              className={`rounded-md py-1.5 text-xs font-semibold transition ${mode === 'password' ? 'bg-sky-600 text-white' : 'text-slate-400 hover:text-slate-200'}`}
            >
              Email & Password
            </button>
          </div>

          <form onSubmit={handleSubmit} className="space-y-4">
            {mode === 'demo' ? (
              <>
                <div>
                  <label className="block text-xs font-medium text-slate-300 mb-1.5">Select Demonstration Persona</label>
                  <select
                    value={email}
                    onChange={(e) => setEmail(e.target.value)}
                    className="w-full rounded-lg bg-slate-950 border border-slate-700 px-3 py-2 text-sm text-slate-100 focus:border-sky-500 focus:outline-none"
                  >
                    {DEMO_PERSONAS.map((p) => (
                      <option key={p.email} value={p.email}>
                        {p.label}
                      </option>
                    ))}
                  </select>
                </div>
                <div>
                  <label className="block text-xs font-medium text-slate-300 mb-1.5">Demo Access Code (if configured by deployment owner)</label>
                  <input
                    type="password"
                    value={accessCode}
                    onChange={(e) => setAccessCode(e.target.value)}
                    placeholder="Leave blank in open local demo mode"
                    className="w-full rounded-lg bg-slate-950 border border-slate-700 px-3 py-2 text-sm text-slate-100 focus:border-sky-500 focus:outline-none"
                  />
                </div>
              </>
            ) : (
              <>
                <div>
                  <label className="block text-xs font-medium text-slate-300 mb-1.5">Work Email</label>
                  <input
                    type="email"
                    required
                    value={email}
                    onChange={(e) => setEmail(e.target.value)}
                    className="w-full rounded-lg bg-slate-950 border border-slate-700 px-3 py-2 text-sm text-slate-100 focus:border-sky-500 focus:outline-none"
                  />
                </div>
                <div>
                  <label className="block text-xs font-medium text-slate-300 mb-1.5">Password</label>
                  <input
                    type="password"
                    required
                    value={password}
                    onChange={(e) => setPassword(e.target.value)}
                    className="w-full rounded-lg bg-slate-950 border border-slate-700 px-3 py-2 text-sm text-slate-100 focus:border-sky-500 focus:outline-none"
                  />
                </div>
              </>
            )}

            {error && (
              <div className="rounded-lg bg-rose-500/10 border border-rose-500/30 px-3 py-2 text-xs text-rose-300">
                {error}
              </div>
            )}

            <button
              type="submit"
              disabled={loading}
              className="w-full flex items-center justify-center gap-2 rounded-lg bg-sky-600 hover:bg-sky-500 disabled:opacity-50 px-4 py-2.5 text-sm font-semibold text-white transition cursor-pointer"
            >
              {loading ? 'Signing in...' : 'Enter AGENTGUARD Console'}
              <ArrowRight className="w-4 h-4" />
            </button>
          </form>

          <p className="mt-5 text-[11px] text-slate-500 leading-relaxed">
            Tip: To test separation of duties (Scenario 4), initiate a CRM update as <strong>Agent Operator</strong> or <strong>Security Admin</strong>, then sign in as <strong>Approver</strong> to authorize it. Self-approval is strictly blocked.
          </p>
        </div>
      </div>
    </div>
  );
}
