import { useEffect, useState } from 'react';
import { AlertTriangle, RefreshCw } from 'lucide-react';
import { api } from '../api';
import type { SecurityAlert } from '../types';
import { formatTimestamp } from '../components/Badges';

export function AlertsPage() {
  const [alerts, setAlerts] = useState<SecurityAlert[]>([]);
  const [loading, setLoading] = useState(false);

  async function load() {
    setLoading(true);
    try {
      const res = await api.listAlerts();
      setAlerts(res.alerts || []);
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    void load();
  }, []);

  const sevStyles: Record<string, string> = {
    CRITICAL: 'bg-rose-500/20 text-rose-300 border-rose-500/40',
    HIGH: 'bg-orange-500/15 text-orange-300 border-orange-500/30',
    MEDIUM: 'bg-amber-500/15 text-amber-300 border-amber-500/30',
    LOW: 'bg-slate-700 text-slate-300 border-slate-600',
  };

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        <div>
          <h2 className="text-2xl font-bold text-white flex items-center gap-2.5">
            <AlertTriangle className="w-6 h-6 text-rose-400" /> Security Alerts
          </h2>
          <p className="text-sm text-slate-400 mt-1">
            Sensitive data detections, secret leaks, unauthorized access attempts, prompt injections, and kill-switch events.
          </p>
        </div>
        <button onClick={() => void load()} className="inline-flex items-center gap-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 px-3 py-2 text-xs text-slate-200 cursor-pointer">
          <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} /> Refresh
        </button>
      </div>

      {alerts.length === 0 ? (
        <div className="bg-slate-900 border border-dashed border-slate-800 rounded-xl p-12 text-center text-sm text-slate-500">
          No security alerts recorded yet. Run scenarios in the Security Playground to trigger real detections.
        </div>
      ) : (
        <div className="space-y-3">
          {alerts.map((al) => (
            <div key={al.id} className="bg-slate-900 border border-slate-800 rounded-xl p-4 flex flex-wrap items-start justify-between gap-4">
              <div className="space-y-1 max-w-3xl">
                <div className="flex flex-wrap items-center gap-2">
                  <span className={`inline-flex rounded border px-2 py-0.5 text-[11px] font-semibold ${sevStyles[al.severity] || sevStyles.LOW}`}>
                    {al.severity}
                  </span>
                  <span className="font-mono text-xs text-sky-300">{al.category}</span>
                  <span className="text-sm font-semibold text-white">{al.title}</span>
                </div>
                <p className="text-xs text-slate-300 leading-relaxed">{al.description}</p>
                <div className="text-[11px] font-mono text-slate-500">
                  Agent: {al.agent_name || al.agent_id || '—'} · Tool: {al.tool || '—'} · Resource: {al.resource_key || '—'}
                </div>
              </div>
              <div className="text-xs text-slate-400 whitespace-nowrap">{formatTimestamp(al.created_at)}</div>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}
