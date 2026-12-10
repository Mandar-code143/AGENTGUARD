import { Layers, ShieldCheck, Lock, FileText } from 'lucide-react';

export function ArchitecturePage() {
  return (
    <div className="space-y-6">
      <div>
        <h2 className="text-2xl font-bold text-white flex items-center gap-2.5">
          <Layers className="w-6 h-6 text-sky-400" /> Technical Architecture & R5 Alignment
        </h2>
        <p className="text-sm text-slate-400 mt-1">
          How AGENTGUARD extends Pipelock Community security scanners into an organisation-centric AI access control gateway.
        </p>
      </div>

      <div className="bg-slate-900 border border-slate-800 rounded-xl p-6 space-y-4">
        <h3 className="text-sm font-semibold text-white">Mandatory Action Gateway Pipeline</h3>
        <div className="grid grid-cols-2 sm:grid-cols-4 lg:grid-cols-7 gap-2 text-center text-xs">
          {[
            '1. AI Agent Proposal',
            '2. Server Identity & Tenant Check',
            '3. RBAC + ABAC (Default-Deny)',
            '4. Pipelock DLP, PII & Lineage',
            '5. Contextual Risk (0-100)',
            '6. ALLOW / APPROVAL / DENY',
            '7. Tool + Output Scan + Hash Chain',
          ].map((step) => (
            <div key={step} className="rounded-lg bg-slate-950 border border-slate-800 p-3 font-medium text-slate-200">
              {step}
            </div>
          ))}
        </div>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-3">
          <h3 className="text-sm font-semibold text-white flex items-center gap-2">
            <ShieldCheck className="w-4 h-4 text-emerald-400" /> Reused Upstream Community Foundations
          </h3>
          <ul className="text-xs text-slate-300 space-y-2 list-disc list-inside">
            <li><span className="font-mono text-sky-300">internal/scanner</span>: 74+ credential DLP detectors, checksum validators, and prompt-injection wording scanner.</li>
            <li><span className="font-mono text-sky-300">internal/redact</span>: Typed irreversible placeholder redactor (<span className="font-mono">&lt;pl:CLASS:N&gt;</span>) ensuring secrets never enter audit logs.</li>
            <li><span className="font-mono text-sky-300">internal/jcs</span>: RFC 8785 canonical JSON parser rejecting duplicate keys for payload-bound approvals and audit digests.</li>
            <li>No proprietary <span className="font-mono">enterprise/</span> (ELv2) code or build tags are compiled into AGENTGUARD.</li>
          </ul>
        </div>

        <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-3">
          <h3 className="text-sm font-semibold text-white flex items-center gap-2">
            <Lock className="w-4 h-4 text-amber-400" /> Original AGENTGUARD Governance Modules
          </h3>
          <ul className="text-xs text-slate-300 space-y-2 list-disc list-inside">
            <li><span className="font-mono text-sky-300">identity & authorization</span>: 5-role RBAC, multi-tenant isolation, agent registry, kill switch, and ABAC resource policies.</li>
            <li><span className="font-mono text-sky-300">data_protection & risk</span>: Indian PAN/Aadhaar/phone detectors, session data-lineage tracking, and explainable 0–100 risk scorer.</li>
            <li><span className="font-mono text-sky-300">gateway & approvals</span>: Single enforcement choke-point with single-use, SHA-256-bound, non-self-approvable human approvals.</li>
            <li><span className="font-mono text-sky-300">audit & storage</span>: Serialized SHA-256 hash chain + Ed25519 checkpoints persisted in PostgreSQL (Supabase) or local SQLite.</li>
          </ul>
        </div>
      </div>

      <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-2">
        <h3 className="text-sm font-semibold text-white flex items-center gap-2">
          <FileText className="w-4 h-4 text-slate-400" /> Honest Security Boundaries & Limitations
        </h3>
        <p className="text-xs text-slate-400 leading-relaxed">
          AGENTGUARD enforces governance over all actions routed through its authenticated Action Gateway and controlled synthetic tools. A cloud-hosted web control plane demonstrates organisational API containment, not host-kernel network isolation. Regex/wording-based prompt-injection scanning reduces risk and flags untrusted documents, while hard RBAC+ABAC policy enforcement remains the authoritative boundary so injected instructions cannot escalate privileges.
        </p>
      </div>
    </div>
  );
}
