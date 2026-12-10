import { useEffect, useState } from 'react';
import {
  ShieldCheck,
  LayoutDashboard,
  Bot,
  Lock,
  Activity,
  Clock,
  AlertTriangle,
  FileCheck2,
  Terminal,
  Layers,
  LogOut,
  Loader2,
} from 'lucide-react';
import { api, setColdStartHook } from './api';
import type { AuditEvent, MeResponse } from './types';
import { LoginPage } from './pages/LoginPage';
import { OverviewPage } from './pages/OverviewPage';
import { AgentsPage } from './pages/AgentsPage';
import { PoliciesPage } from './pages/PoliciesPage';
import { ActivityPage } from './pages/ActivityPage';
import { ApprovalsPage } from './pages/ApprovalsPage';
import { AlertsPage } from './pages/AlertsPage';
import { AuditPage } from './pages/AuditPage';
import { PlaygroundPage } from './pages/PlaygroundPage';
import { ArchitecturePage } from './pages/ArchitecturePage';

const NAV_ITEMS = [
  { id: 'overview', label: 'Overview', icon: LayoutDashboard },
  { id: 'playground', label: 'Security Playground', icon: Terminal },
  { id: 'agents', label: 'Agent Management', icon: Bot },
  { id: 'policies', label: 'Permissions & Policies', icon: Lock },
  { id: 'activity', label: 'Live Activity', icon: Activity },
  { id: 'approvals', label: 'Approval Centre', icon: Clock },
  { id: 'alerts', label: 'Security Alerts', icon: AlertTriangle },
  { id: 'audit', label: 'Audit & Verification', icon: FileCheck2 },
  { id: 'architecture', label: 'Architecture', icon: Layers },
];

export function App() {
  const [me, setMe] = useState<MeResponse | null>(null);
  const [checkingAuth, setCheckingAuth] = useState(true);
  const [coldWaking, setColdWaking] = useState(false);
  const [tab, setTab] = useState('overview');
  const [liveEvents, setLiveEvents] = useState<AuditEvent[]>([]);

  async function refreshMe() {
    setCheckingAuth(true);
    try {
      const profile = await api.me();
      setMe(profile);
    } catch {
      setMe(null);
    } finally {
      setCheckingAuth(false);
    }
  }

  useEffect(() => {
    setColdStartHook(setColdWaking);
    void refreshMe();
    return () => setColdStartHook(null);
  }, []);

  useEffect(() => {
    if (!me) return;
    const es = new EventSource('/api/v1/events/stream', { withCredentials: true });
    es.addEventListener('audit_event', (e) => {
      try {
        const parsed = JSON.parse((e as MessageEvent).data);
        if (parsed?.payload) {
          setLiveEvents((prev) => [parsed.payload as AuditEvent, ...prev].slice(0, 50));
        }
      } catch {
        // ignore malformed stream frame
      }
    });
    return () => es.close();
  }, [me?.user.user_id]);

  async function handleLogout() {
    await api.logout();
    setMe(null);
  }

  if (checkingAuth) {
    return (
      <div className="min-h-screen bg-slate-950 text-slate-200 flex flex-col items-center justify-center gap-3 p-6">
        <Loader2 className="w-8 h-8 text-sky-400 animate-spin" />
        <div className="text-sm font-medium">
          {coldWaking ? 'Waking up AGENTGUARD control plane (free-tier cold start)...' : 'Connecting to AGENTGUARD...'}
        </div>
      </div>
    );
  }

  if (!me) {
    return <LoginPage onSuccess={() => void refreshMe()} />;
  }

  return (
    <div className="min-h-screen bg-slate-950 text-slate-100 flex flex-col lg:flex-row">
      {coldWaking && (
        <div className="fixed bottom-4 right-4 z-50 rounded-lg bg-slate-900 border border-sky-500/40 px-4 py-2.5 text-xs text-sky-300 shadow-lg flex items-center gap-2">
          <Loader2 className="w-4 h-4 animate-spin" />
          Waking up backend service...
        </div>
      )}

      <aside className="w-full lg:w-64 bg-slate-900 border-b lg:border-b-0 lg:border-r border-slate-800 flex flex-col justify-between shrink-0">
        <div>
          <div className="p-5 border-b border-slate-800">
            <div className="flex items-center gap-2.5">
              <div className="p-2 rounded-lg bg-sky-500/15 border border-sky-500/30 text-sky-400">
                <ShieldCheck className="w-5 h-5" />
              </div>
              <div>
                <div className="font-bold tracking-tight text-white text-base">AGENTGUARD</div>
                <div className="text-[11px] text-slate-400">R5 Access & Audit Control</div>
              </div>
            </div>
          </div>

          <nav className="p-3 space-y-1 flex lg:flex-col overflow-x-auto">
            {NAV_ITEMS.map((item) => {
              const Icon = item.icon;
              const active = tab === item.id;
              return (
                <button
                  key={item.id}
                  onClick={() => setTab(item.id)}
                  className={`flex items-center gap-2.5 px-3 py-2 rounded-lg text-xs font-medium whitespace-nowrap transition cursor-pointer ${
                    active
                      ? 'bg-sky-600/20 text-sky-300 border border-sky-500/30'
                      : 'text-slate-400 hover:text-slate-200 hover:bg-slate-800/60 border border-transparent'
                  }`}
                >
                  <Icon className="w-4 h-4 shrink-0" />
                  <span>{item.label}</span>
                </button>
              );
            })}
          </nav>
        </div>

        <div className="p-4 border-t border-slate-800 space-y-3">
          <div className="rounded-lg bg-slate-950 border border-slate-800 p-3 text-xs space-y-1">
            <div className="font-semibold text-slate-200 truncate">{me.user.display_name}</div>
            <div className="font-mono text-[11px] text-sky-300">{me.user.role}</div>
            <div className="text-[11px] text-slate-500 truncate">{me.organisation?.name || me.user.org_id}</div>
          </div>
          <button
            onClick={() => void handleLogout()}
            className="w-full flex items-center justify-center gap-2 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 py-2 text-xs font-medium text-slate-200 cursor-pointer"
          >
            <LogOut className="w-3.5 h-3.5" /> Switch User / Sign Out
          </button>
        </div>
      </aside>

      <main className="flex-1 min-w-0 p-6 lg:p-8 max-w-7xl">
        {tab === 'overview' && <OverviewPage onNavigate={setTab} />}
        {tab === 'agents' && <AgentsPage userRole={me.user.role} />}
        {tab === 'policies' && <PoliciesPage userRole={me.user.role} />}
        {tab === 'activity' && <ActivityPage liveEvents={liveEvents} />}
        {tab === 'approvals' && <ApprovalsPage userRole={me.user.role} userId={me.user.user_id} />}
        {tab === 'alerts' && <AlertsPage />}
        {tab === 'audit' && <AuditPage userRole={me.user.role} />}
        {tab === 'playground' && <PlaygroundPage userRole={me.user.role} llmConfigured={me.llm_configured} />}
        {tab === 'architecture' && <ArchitecturePage />}
      </main>
    </div>
  );
}

export default App;
