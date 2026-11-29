import { useEffect, useState } from 'react';
import {
  ShieldCheck,
  Cpu,
  Cloud,
  Unlock,
  Lock,
  Activity,
  ChevronDown,
  ChevronUp,
  Plus,
  Trash2,
} from 'lucide-react';
import {
  checkChromeOnDeviceAvailability,
  DEFAULT_POLICY,
  warmUpOnDeviceModel,
} from '../ai/hybridEngine';
import { isFirebaseConfigured } from '../firebase/config';
import {
  fetchRemotePolicy,
  incrementProtectionStats,
  loginAnonymously,
  saveUserWatchlist,
  subscribeAuth,
} from '../firebase/services';
import type {
  AuditLogEntry,
  CustomRule,
  LeakCategory,
  ProtectionStats,
  RemotePolicyConfig,
} from '../shared/types';

const DEFAULT_STATS: ProtectionStats = {
  totalScans: 0,
  onDeviceScans: 0,
  cloudFallbackScans: 0,
  localGuardScans: 0,
  totalPromptsProtected: 0,
  totalSecretsMasked: 0,
  cloudAudits: 0,
  responsesRestored: 0,
};

function formatTime(ts: number): string {
  return new Date(ts).toLocaleTimeString([], {
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
  });
}

function engineBadgeStyle(mode: AuditLogEntry['engineMode']) {
  if (mode === 'on-device') {
    return {
      label: 'On-Device',
      cls: 'bg-emerald-500/15 text-emerald-300 border-emerald-500/40',
    };
  }
  if (mode === 'cloud-fallback' || mode === 'cloud-audit') {
    return {
      label: mode === 'cloud-audit' ? 'Cloud Audit' : 'Cloud Fallback',
      cls: 'bg-sky-500/15 text-sky-300 border-sky-500/40',
    };
  }
  if (mode === 'local-dom') {
    return {
      label: 'Local Browser',
      cls: 'bg-purple-500/15 text-purple-300 border-purple-500/40',
    };
  }
  return {
    label: 'Local Guard',
    cls: 'bg-amber-500/15 text-amber-300 border-amber-500/40',
  };
}

export default function App() {
  const [stats, setStats] = useState<ProtectionStats>(DEFAULT_STATS);
  const [logs, setLogs] = useState<AuditLogEntry[]>([]);
  const [nanoState, setNanoState] = useState<string>('checking...');
  const [warmupPct, setWarmupPct] = useState<number | null>(null);
  const [policy, setPolicy] = useState<RemotePolicyConfig>(DEFAULT_POLICY);
  const [uid, setUid] = useState<string | null>(null);
  const [armedCount, setArmedCount] = useState(0);

  const [showWatchlist, setShowWatchlist] = useState(false);
  const [customRules, setCustomRules] = useState<CustomRule[]>([]);
  const [newKeyword, setNewKeyword] = useState('');
  const [newCategory, setNewCategory] = useState<LeakCategory>('ORG');

  useEffect(() => {
    checkChromeOnDeviceAvailability().then(setNanoState);
    fetchRemotePolicy().then(setPolicy);

    chrome.storage?.local
      ?.get([
        'zeroleak_stats',
        'zeroleak_audit_logs',
        'zeroleak_token_map',
        'zeroleak_custom_rules',
      ])
      .then((res) => {
        if (res.zeroleak_stats) setStats({ ...DEFAULT_STATS, ...res.zeroleak_stats });
        if (Array.isArray(res.zeroleak_audit_logs)) setLogs(res.zeroleak_audit_logs);
        if (res.zeroleak_token_map) {
          setArmedCount(new Set(Object.values(res.zeroleak_token_map)).size);
        }
        if (Array.isArray(res.zeroleak_custom_rules)) {
          setCustomRules(res.zeroleak_custom_rules);
        }
      })
      .catch(() => {});

    // Live updates whenever content/background records a new scan, mask, audit, or restore
    const storageListener = (
      changes: Record<string, chrome.storage.StorageChange>,
      areaName: string
    ) => {
      if (areaName !== 'local') return;
      if (changes.zeroleak_stats?.newValue) {
        setStats({ ...DEFAULT_STATS, ...changes.zeroleak_stats.newValue });
      }
      if (Array.isArray(changes.zeroleak_audit_logs?.newValue)) {
        setLogs(changes.zeroleak_audit_logs.newValue);
      }
      if (changes.zeroleak_token_map?.newValue) {
        setArmedCount(new Set(Object.values(changes.zeroleak_token_map.newValue)).size);
      }
    };
    chrome.storage?.onChanged?.addListener(storageListener);

    // Silent anonymous Firebase Auth for Firestore anonymized counters
    const unsub = subscribeAuth((user) => {
      if (user) {
        setUid(user.uid);
      } else if (isFirebaseConfigured()) {
        loginAnonymously().catch(() => {});
      }
    });

    return () => {
      chrome.storage?.onChanged?.removeListener(storageListener);
      unsub();
    };
  }, []);

  // Periodically sync anonymized counts to Firestore when uid is present
  useEffect(() => {
    if (!uid || stats.totalPromptsProtected === 0) return;
    incrementProtectionStats(uid, {
      totalPromptsProtected: 0,
    });
  }, [uid, stats.totalPromptsProtected]);

  const handleEnableNano = async () => {
    setWarmupPct(0);
    await warmUpOnDeviceModel(policy, (pct) => setWarmupPct(pct));
    setWarmupPct(null);
    checkChromeOnDeviceAvailability().then(setNanoState);
  };

  const handleClearLogs = async () => {
    setLogs([]);
    await chrome.storage?.local?.set({ zeroleak_audit_logs: [] });
  };

  const handleAddRule = async () => {
    const kw = newKeyword.trim();
    if (!kw) return;
    const next: CustomRule[] = [
      ...customRules,
      { id: `${Date.now()}`, keyword: kw, category: newCategory },
    ];
    setCustomRules(next);
    setNewKeyword('');
    await chrome.storage?.local?.set({ zeroleak_custom_rules: next });
    if (uid) await saveUserWatchlist(uid, next);
  };

  const handleDeleteRule = async (id: string) => {
    const next = customRules.filter((r) => r.id !== id);
    setCustomRules(next);
    await chrome.storage?.local?.set({ zeroleak_custom_rules: next });
    if (uid) await saveUserWatchlist(uid, next);
  };

  return (
    <div className="min-h-screen bg-slate-950 text-slate-100 flex flex-col">
      {/* Read-Only Trust Header */}
      <header className="border-b border-slate-800/80 bg-slate-900/90 px-4 py-3.5 backdrop-blur">
        <div className="flex items-center justify-between gap-2">
          <div className="flex items-center gap-2.5">
            <div className="h-9 w-9 rounded-xl bg-emerald-500/15 border border-emerald-500/40 flex items-center justify-center text-emerald-400">
              <ShieldCheck className="w-5 h-5" />
            </div>
            <div>
              <div className="flex items-center gap-2">
                <h1 className="text-sm font-bold tracking-tight text-white">ZeroLeak</h1>
                <span className="inline-flex items-center gap-1 rounded-full bg-emerald-500/15 border border-emerald-500/30 px-2 py-0.5 text-[10px] font-semibold text-emerald-300">
                  <span className="w-1.5 h-1.5 rounded-full bg-emerald-400 animate-pulse" />
                  Auto-Guard On
                </span>
              </div>
              <p className="text-[11px] text-slate-400">
                Read-Only Transparency & Audit Logs
              </p>
            </div>
          </div>
        </div>

        {/* Live Environment Summary Strip */}
        <div className="mt-3 rounded-lg border border-slate-800 bg-slate-950/90 px-3 py-2 flex items-center justify-between text-[11px]">
          <div className="flex items-center gap-1.5 text-slate-300">
            <Cpu className="w-3.5 h-3.5 text-emerald-400" />
            <span>
              Primary AI:{' '}
              <strong className="text-white">
                {nanoState === 'available'
                  ? 'Gemini Nano (On-Device)'
                  : `Hybrid (${policy.fallbackModelName} fallback)`}
              </strong>
            </span>
          </div>
          {nanoState === 'downloadable' && (
            <button
              type="button"
              onClick={handleEnableNano}
              className="rounded bg-emerald-500/20 border border-emerald-500/40 px-2 py-0.5 text-[10px] font-semibold text-emerald-300 hover:bg-emerald-500/30 cursor-pointer"
            >
              {warmupPct !== null ? `${warmupPct}%` : 'Download Nano'}
            </button>
          )}
        </div>
      </header>

      <main className="flex-1 overflow-y-auto p-4 space-y-4">
        {/* Read-Only Trust Metrics */}
        <section className="grid grid-cols-2 gap-2.5">
          <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-3">
            <div className="flex items-center justify-between text-slate-400 text-[11px]">
              <span>Total Scans</span>
              <Activity className="w-3.5 h-3.5 text-slate-500" />
            </div>
            <div className="mt-1 text-xl font-bold text-white">{stats.totalScans}</div>
            <div className="mt-1 text-[10px] text-slate-400">
              {stats.onDeviceScans} local AI · {stats.cloudFallbackScans} fallback ·{' '}
              {stats.localGuardScans} regex
            </div>
          </div>

          <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-3">
            <div className="flex items-center justify-between text-slate-400 text-[11px]">
              <span>Secrets Masked</span>
              <Lock className="w-3.5 h-3.5 text-emerald-400" />
            </div>
            <div className="mt-1 text-xl font-bold text-emerald-400">
              {stats.totalSecretsMasked}
            </div>
            <div className="mt-1 text-[10px] text-slate-400">
              Across {stats.totalPromptsProtected} prompt(s)
            </div>
          </div>

          <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-3">
            <div className="flex items-center justify-between text-slate-400 text-[11px]">
              <span>Opt-In Cloud Audits</span>
              <Cloud className="w-3.5 h-3.5 text-sky-400" />
            </div>
            <div className="mt-1 text-xl font-bold text-sky-400">{stats.cloudAudits}</div>
            <div className="mt-1 text-[10px] text-slate-400">
              Masked tokens only · {policy.cloudModelName}
            </div>
          </div>

          <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-3">
            <div className="flex items-center justify-between text-slate-400 text-[11px]">
              <span>Replies Restored</span>
              <Unlock className="w-3.5 h-3.5 text-purple-400" />
            </div>
            <div className="mt-1 text-xl font-bold text-purple-400">
              {stats.responsesRestored}
            </div>
            <div className="mt-1 text-[10px] text-slate-400 flex items-center justify-between gap-2">
              <span>{armedCount} secret(s) in local vault</span>
              {armedCount > 0 && (
                <button
                  type="button"
                  onClick={async () => {
                    setArmedCount(0);
                    await chrome.storage?.local?.set({ zeroleak_token_map: {} });
                  }}
                  className="text-[10px] text-slate-400 hover:text-rose-300 underline cursor-pointer"
                >
                  Reset Vault
                </button>
              )}
            </div>
          </div>
        </section>

        {/* Live Chronological Audit Feed */}
        <section className="rounded-xl border border-slate-800 bg-slate-900/50 p-3.5 space-y-3">
          <div className="flex items-center justify-between">
            <div>
              <h2 className="text-xs font-bold uppercase tracking-wider text-slate-200">
                Activity & Model Audit Log <span className="text-[10px] font-normal text-slate-500">(Newest first)</span>
              </h2>
              <p className="text-[10px] text-slate-500">
                Raw secret text is never stored or uploaded — placeholders only.
              </p>
            </div>
            {logs.length > 0 && (
              <button
                type="button"
                onClick={handleClearLogs}
                className="text-[11px] text-slate-400 hover:text-rose-300 cursor-pointer"
              >
                Clear
              </button>
            )}
          </div>

          {logs.length === 0 ? (
            <div className="rounded-lg border border-dashed border-slate-800 p-5 text-center text-xs text-slate-500">
              Just chat normally in ChatGPT, Claude, Gemini, or the Sandbox. Every scan,
              mask, cloud check, and local restore appears here automatically.
            </div>
          ) : (
            <div className="space-y-2 max-h-[380px] overflow-y-auto pr-1">
              {logs.map((item) => {
                const badge = engineBadgeStyle(item.engineMode);
                return (
                  <div
                    key={item.id}
                    className="rounded-lg border border-slate-800/90 bg-slate-950/90 p-2.5 space-y-1.5"
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span
                        className={`inline-flex items-center rounded-full border px-2 py-0.5 text-[10px] font-semibold ${badge.cls}`}
                      >
                        {badge.label}
                      </span>
                      <span className="text-[10px] text-slate-500 font-mono">
                        {item.host} · {formatTime(item.timestamp)}
                      </span>
                    </div>

                    <p className="text-xs text-slate-200">{item.details}</p>

                    <div className="flex items-center justify-between gap-2 text-[10px] text-slate-400">
                      <span className="font-mono truncate">
                        Model: {item.modelLabel}
                        {item.latencyMs !== undefined ? ` (${item.latencyMs}ms)` : ''}
                      </span>
                    </div>

                    {item.tokensPreview && item.tokensPreview.length > 0 && (
                      <div className="flex flex-wrap gap-1 pt-0.5">
                        {item.tokensPreview.slice(0, 5).map((tok, i) => (
                          <code
                            key={`${tok}-${i}`}
                            className="rounded bg-slate-900 border border-slate-800 px-1.5 py-0.5 text-[10px] text-emerald-300 font-mono"
                          >
                            {tok}
                          </code>
                        ))}
                      </div>
                    )}
                  </div>
                );
              })}
            </div>
          )}
        </section>

        {/* Minimal Collapsible Custom Watchlist (Hidden by default to keep UI clutter-free) */}
        <section className="rounded-xl border border-slate-800/80 bg-slate-900/40 overflow-hidden">
          <button
            type="button"
            onClick={() => setShowWatchlist((v) => !v)}
            className="w-full px-3.5 py-2.5 flex items-center justify-between text-xs font-medium text-slate-300 hover:bg-slate-900/70 cursor-pointer"
          >
            <span>Custom Secret Watchlist ({customRules.length})</span>
            {showWatchlist ? (
              <ChevronUp className="w-4 h-4 text-slate-500" />
            ) : (
              <ChevronDown className="w-4 h-4 text-slate-500" />
            )}
          </button>

          {showWatchlist && (
            <div className="p-3.5 pt-1 space-y-2.5 border-t border-slate-800/80">
              <div className="flex gap-1.5">
                <input
                  type="text"
                  value={newKeyword}
                  onChange={(e) => setNewKeyword(e.target.value)}
                  placeholder="Add keyword (e.g. Project Apollo)"
                  className="flex-1 rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-white"
                />
                <select
                  value={newCategory}
                  onChange={(e) => setNewCategory(e.target.value as LeakCategory)}
                  className="rounded-lg border border-slate-700 bg-slate-950 px-2 py-1.5 text-xs text-slate-200"
                >
                  <option value="ORG">ORG</option>
                  <option value="PERSON">PERSON</option>
                  <option value="CUSTOM">CUSTOM</option>
                  <option value="SECRET">SECRET</option>
                </select>
                <button
                  type="button"
                  onClick={handleAddRule}
                  className="rounded-lg bg-emerald-500 hover:bg-emerald-400 px-2.5 py-1.5 text-slate-950 cursor-pointer"
                >
                  <Plus className="w-4 h-4" />
                </button>
              </div>

              {customRules.map((rule) => (
                <div
                  key={rule.id}
                  className="flex items-center justify-between rounded-lg border border-slate-800 bg-slate-950 px-2.5 py-1.5 text-xs"
                >
                  <span>
                    {rule.keyword}{' '}
                    <span className="text-[10px] text-emerald-400 font-mono">
                      [{rule.category}]
                    </span>
                  </span>
                  <button
                    type="button"
                    onClick={() => handleDeleteRule(rule.id)}
                    className="text-slate-500 hover:text-rose-400 cursor-pointer"
                  >
                    <Trash2 className="w-3.5 h-3.5" />
                  </button>
                </div>
              ))}
            </div>
          )}
        </section>
      </main>
    </div>
  );
}
