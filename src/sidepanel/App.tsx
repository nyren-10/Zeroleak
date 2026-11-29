import { useCallback, useEffect, useRef, useState } from 'react';
import type { User } from 'firebase/auth';
import {
  ShieldCheck,
  Sparkles,
  Cloud,
  Cpu,
  Lock,
  Unlock,
  Send,
  AlertTriangle,
  Plus,
  Trash2,
  Settings,
  ListChecks,
  CheckCircle2,
  WifiOff,
  ExternalLink,
} from 'lucide-react';
import {
  checkChromeOnDeviceAvailability,
  DEFAULT_POLICY,
  runCloudMosaicAudit,
  scanPromptLocally,
  warmUpOnDeviceModel,
} from '../ai/hybridEngine';
import { isFirebaseConfigured } from '../firebase/config';
import {
  fetchRemotePolicy,
  incrementProtectionStats,
  loadUserWatchlistAndStats,
  loginAnonymously,
  loginWithEmail,
  logoutFirebase,
  saveUserWatchlist,
  subscribeAuth,
} from '../firebase/services';
import { buildMaskedPrompt } from '../shared/masking';
import type {
  CloudAuditResult,
  CustomRule,
  ExtensionMessage,
  LeakCategory,
  LocalScanResult,
  MaskingStyle,
  ProtectionStats,
  RemotePolicyConfig,
  RestoredLogItem,
} from '../shared/types';

type TabId = 'shield' | 'watchlist' | 'settings';

export default function App() {
  const [tab, setTab] = useState<TabId>('shield');
  const [activeHost, setActiveHost] = useState<string>('');
  const [scanResult, setScanResult] = useState<LocalScanResult | null>(null);
  const [cloudAudit, setCloudAudit] = useState<CloudAuditResult | null>(null);
  const [isScanning, setIsScanning] = useState(false);
  const [isAuditing, setIsAuditing] = useState(false);
  const [forceOfflineOnly, setForceOfflineOnly] = useState(false);
  const [maskingStyle, setMaskingStyle] = useState<MaskingStyle>('context-rich');
  const [statusBanner, setStatusBanner] = useState<string | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  const [nanoState, setNanoState] = useState<string>('checking...');
  const [warmupPct, setWarmupPct] = useState<number | null>(null);
  const [activeTokenMap, setActiveTokenMap] = useState<Record<string, string>>({});
  const [restoredLog, setRestoredLog] = useState<RestoredLogItem[]>([]);

  const [user, setUser] = useState<User | null>(null);
  const [authEmail, setAuthEmail] = useState('');
  const [authPass, setAuthPass] = useState('');
  const [policy, setPolicy] = useState<RemotePolicyConfig>(DEFAULT_POLICY);
  const [customRules, setCustomRules] = useState<CustomRule[]>([]);
  const [newKeyword, setNewKeyword] = useState('');
  const [newCategory, setNewCategory] = useState<LeakCategory>('ORG');
  const [stats, setStats] = useState<ProtectionStats>({
    totalPromptsProtected: 0,
    totalSecretsMasked: 0,
    onDeviceScans: 0,
    cloudAudits: 0,
    responsesRestored: 0,
  });

  const policyRef = useRef(policy);
  const rulesRef = useRef(customRules);
  const offlineRef = useRef(forceOfflineOnly);
  const tokenMapRef = useRef(activeTokenMap);
  const styleRef = useRef(maskingStyle);
  policyRef.current = policy;
  rulesRef.current = customRules;
  offlineRef.current = forceOfflineOnly;
  tokenMapRef.current = activeTokenMap;
  styleRef.current = maskingStyle;

  const persistStats = useCallback(
    (deltas: Partial<ProtectionStats>) => {
      setStats((prev) => {
        const updated: ProtectionStats = {
          totalPromptsProtected:
            prev.totalPromptsProtected + (deltas.totalPromptsProtected || 0),
          totalSecretsMasked: prev.totalSecretsMasked + (deltas.totalSecretsMasked || 0),
          onDeviceScans: prev.onDeviceScans + (deltas.onDeviceScans || 0),
          cloudAudits: prev.cloudAudits + (deltas.cloudAudits || 0),
          responsesRestored: prev.responsesRestored + (deltas.responsesRestored || 0),
        };
        chrome.storage?.local?.set({ zeroleak_stats: updated });
        return updated;
      });
      incrementProtectionStats(user?.uid || null, deltas);
    },
    [user]
  );

  const runLiveScan = useCallback(
    async (text: string, host: string, autoTriggerCloud = false) => {
      const trimmed = text.trim();
      if (!trimmed) return;
      setActiveHost(host || 'active tab');
      setErrorMsg(null);
      setStatusBanner(null);
      setCloudAudit(null);
      setIsScanning(true);

      try {
        const result = await scanPromptLocally(
          trimmed,
          rulesRef.current,
          policyRef.current,
          offlineRef.current,
          tokenMapRef.current,
          styleRef.current
        );
        setScanResult(result);
        chrome.storage?.local?.set({ zeroleak_latest_scan: result });

        if (result.engine.mode === 'on-device') {
          persistStats({ onDeviceScans: 1 });
        }

        if (autoTriggerCloud && policyRef.current.enableMosaicAudit) {
          setIsAuditing(true);
          try {
            const audit = await runCloudMosaicAudit(
              result.maskedPrompt,
              result.tokenMap,
              policyRef.current
            );
            setCloudAudit(audit);
            persistStats({ cloudAudits: 1 });
          } finally {
            setIsAuditing(false);
          }
        }
      } catch (err) {
        setErrorMsg(err instanceof Error ? err.message : 'Scan failed.');
      } finally {
        setIsScanning(false);
      }
    },
    [persistStats]
  );

  useEffect(() => {
    checkChromeOnDeviceAvailability().then(setNanoState);

    chrome.storage?.local
      ?.get([
        'zeroleak_latest_draft',
        'zeroleak_token_map',
        'zeroleak_custom_rules',
        'zeroleak_stats',
        'zeroleak_masking_style',
      ])
      .then((res) => {
        if (res.zeroleak_token_map) {
          setActiveTokenMap(res.zeroleak_token_map);
          tokenMapRef.current = res.zeroleak_token_map;
        }
        if (
          res.zeroleak_masking_style === 'exact' ||
          res.zeroleak_masking_style === 'context-rich'
        ) {
          setMaskingStyle(res.zeroleak_masking_style);
          styleRef.current = res.zeroleak_masking_style;
        }
        if (Array.isArray(res.zeroleak_custom_rules)) {
          setCustomRules(res.zeroleak_custom_rules);
        }
        if (res.zeroleak_stats) setStats(res.zeroleak_stats);
        if (res.zeroleak_latest_draft?.text) {
          runLiveScan(
            res.zeroleak_latest_draft.text,
            res.zeroleak_latest_draft.host || 'active tab',
            Boolean(res.zeroleak_latest_draft.triggerCloudAudit)
          );
        }
      })
      .catch(() => {});

    fetchRemotePolicy().then(setPolicy);

    const unsub = subscribeAuth(async (u) => {
      setUser(u);
      if (u) {
        const remote = await loadUserWatchlistAndStats(u.uid);
        if (remote.rules.length > 0) {
          setCustomRules(remote.rules);
          chrome.storage?.local?.set({ zeroleak_custom_rules: remote.rules });
        }
        setStats((prev) => ({
          totalPromptsProtected: Math.max(prev.totalPromptsProtected, remote.stats.totalPromptsProtected),
          totalSecretsMasked: Math.max(prev.totalSecretsMasked, remote.stats.totalSecretsMasked),
          onDeviceScans: Math.max(prev.onDeviceScans, remote.stats.onDeviceScans),
          cloudAudits: Math.max(prev.cloudAudits, remote.stats.cloudAudits),
          responsesRestored: Math.max(prev.responsesRestored, remote.stats.responsesRestored),
        }));
      }
    });

    return () => unsub();
  }, [runLiveScan]);

  useEffect(() => {
    if (!chrome.runtime?.onMessage) return;
    const listener = (message: ExtensionMessage) => {
      if (message.type === 'PROMPT_CAPTURED') {
        runLiveScan(
          message.payload.text,
          message.payload.host,
          Boolean(message.payload.triggerCloudAudit)
        );
      }
      if (message.type === 'RESPONSE_RESTORED') {
        setStats((prev) => ({
          ...prev,
          responsesRestored: prev.responsesRestored + message.count,
        }));
        if (message.items && message.items.length > 0) {
          setRestoredLog((prev) => [...message.items!, ...prev].slice(0, 6));
        }
      }
      if (message.type === 'STATS_DELTA') {
        chrome.storage?.local?.get(['zeroleak_stats', 'zeroleak_token_map']).then((res) => {
          if (res.zeroleak_stats) setStats(res.zeroleak_stats);
          if (res.zeroleak_token_map) setActiveTokenMap(res.zeroleak_token_map);
        });
      }
    };
    chrome.runtime.onMessage.addListener(listener);
    return () => chrome.runtime.onMessage.removeListener(listener);
  }, [runLiveScan]);

  const handleToggleMaskingStyle = (nextStyle: MaskingStyle) => {
    setMaskingStyle(nextStyle);
    styleRef.current = nextStyle;
    chrome.storage?.local?.set({ zeroleak_masking_style: nextStyle });
    if (scanResult) {
      const rebuilt = buildMaskedPrompt(
        scanResult.originalPrompt,
        scanResult.leaks.map((l) => ({
          original: l.original,
          category: l.category,
          reason: l.reason,
          contextHint: l.contextHint,
          source: l.source,
          confidence: l.confidence,
        })),
        activeTokenMap,
        nextStyle
      );
      const updated: LocalScanResult = {
        ...scanResult,
        maskedPrompt: rebuilt.maskedPrompt,
        leaks: rebuilt.leaks,
        tokenMap: rebuilt.tokenMap,
        maskingStyle: nextStyle,
      };
      setScanResult(updated);
      setCloudAudit(null);
      chrome.storage?.local?.set({ zeroleak_latest_scan: updated });
    }
  };

  const handleDismissLeak = (leakId: string) => {
    if (!scanResult) return;
    const remaining = scanResult.leaks.filter((l) => l.id !== leakId);
    const rebuilt = buildMaskedPrompt(
      scanResult.originalPrompt,
      remaining.map((l) => ({
        original: l.original,
        category: l.category,
        reason: l.reason,
        contextHint: l.contextHint,
        source: l.source,
        confidence: l.confidence,
      })),
      activeTokenMap,
      maskingStyle
    );
    const updated: LocalScanResult = {
      ...scanResult,
      leaks: rebuilt.leaks,
      maskedPrompt: rebuilt.maskedPrompt,
      tokenMap: rebuilt.tokenMap,
    };
    setScanResult(updated);
    chrome.storage?.local?.set({ zeroleak_latest_scan: updated });
  };

  const handleApplyAndSend = async (
    textToApply: string,
    tokenMapToStore: Record<string, string>,
    autoSubmit: boolean
  ) => {
    setErrorMsg(null);
    const mergedMap = { ...activeTokenMap, ...tokenMapToStore };
    setActiveTokenMap(mergedMap);
    await chrome.storage?.local?.set({ zeroleak_token_map: mergedMap });

    persistStats({
      totalPromptsProtected: 1,
      totalSecretsMasked: scanResult?.leaks.length || 0,
    });

    try {
      const [activeTab] = await chrome.tabs.query({ active: true, currentWindow: true });
      if (activeTab?.id) {
        const res = (await chrome.tabs.sendMessage(activeTab.id, {
          type: 'APPLY_MASKED_PROMPT',
          maskedText: textToApply,
          tokenMap: mergedMap,
          autoSubmit,
        } satisfies ExtensionMessage)) as { ok: boolean } | undefined;

        if (res?.ok) {
          setStatusBanner(
            autoSubmit
              ? `Masked & sent on ${activeHost}! Step 3 auto-restore armed.`
              : `Applied masked prompt to ${activeHost}.`
          );
          return;
        }
      }
    } catch {
      // Fallback if page disconnected
    }

    await navigator.clipboard.writeText(textToApply);
    setStatusBanner('Copied masked prompt to clipboard & armed Step 3 auto-restore.');
  };

  const handleRunStep2CloudAudit = async () => {
    if (!scanResult) return;
    setErrorMsg(null);
    setIsAuditing(true);
    try {
      const audit = await runCloudMosaicAudit(
        scanResult.maskedPrompt,
        scanResult.tokenMap,
        policy
      );
      setCloudAudit(audit);
      persistStats({ cloudAudits: 1 });
    } catch (err) {
      setErrorMsg(
        err instanceof Error
          ? err.message
          : 'Cloud audit requires Firebase & internet access.'
      );
    } finally {
      setIsAuditing(false);
    }
  };

  const handleWarmUpNano = async () => {
    setWarmupPct(0);
    const res = await warmUpOnDeviceModel(policy, (pct) => setWarmupPct(pct));
    setWarmupPct(null);
    setStatusBanner(res.message);
    checkChromeOnDeviceAvailability().then(setNanoState);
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
    if (user) await saveUserWatchlist(user.uid, next);
  };

  const handleDeleteRule = async (id: string) => {
    const next = customRules.filter((r) => r.id !== id);
    setCustomRules(next);
    await chrome.storage?.local?.set({ zeroleak_custom_rules: next });
    if (user) await saveUserWatchlist(user.uid, next);
  };

  const handleClearVault = async () => {
    setActiveTokenMap({});
    setRestoredLog([]);
    await chrome.storage?.local?.set({ zeroleak_token_map: {} });
    setStatusBanner('Local restoration vault cleared.');
  };

  const armedUniqueSecrets = new Set(Object.values(activeTokenMap)).size;

  return (
    <div className="min-h-screen bg-slate-950 text-slate-100 flex flex-col">
      <header className="border-b border-slate-800/80 bg-slate-900/80 px-4 py-3 backdrop-blur">
        <div className="flex items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <div className="h-8 w-8 rounded-lg bg-emerald-500/15 border border-emerald-500/40 flex items-center justify-center text-emerald-400">
              <ShieldCheck className="w-5 h-5" />
            </div>
            <div>
              <h1 className="text-sm font-bold tracking-tight text-white">ZeroLeak</h1>
              <p className="text-[11px] text-slate-400">Live Chatbox Firewall</p>
            </div>
          </div>

          <button
            type="button"
            onClick={() => setForceOfflineOnly((v) => !v)}
            title="Toggle strict local-only mode"
            className={`flex items-center gap-1.5 px-2.5 py-1 rounded-full text-[11px] font-medium border transition ${
              forceOfflineOnly
                ? 'bg-amber-500/15 border-amber-500/50 text-amber-300'
                : 'bg-slate-800 border-slate-700 text-slate-300 hover:border-slate-600'
            }`}
          >
            <WifiOff className="w-3 h-3" />
            {forceOfflineOnly ? 'Strict Local' : 'Hybrid Auto'}
          </button>
        </div>

        <nav className="mt-3 grid grid-cols-3 gap-1 rounded-lg bg-slate-950/80 p-1 border border-slate-800">
          <button
            type="button"
            onClick={() => setTab('shield')}
            className={`flex items-center justify-center gap-1.5 rounded-md py-1.5 text-xs font-medium transition ${
              tab === 'shield'
                ? 'bg-emerald-500/20 text-emerald-300 border border-emerald-500/30'
                : 'text-slate-400 hover:text-slate-200'
            }`}
          >
            <Lock className="w-3.5 h-3.5" /> Live Shield
          </button>
          <button
            type="button"
            onClick={() => setTab('watchlist')}
            className={`flex items-center justify-center gap-1.5 rounded-md py-1.5 text-xs font-medium transition ${
              tab === 'watchlist'
                ? 'bg-emerald-500/20 text-emerald-300 border border-emerald-500/30'
                : 'text-slate-400 hover:text-slate-200'
            }`}
          >
            <ListChecks className="w-3.5 h-3.5" /> Watchlist
          </button>
          <button
            type="button"
            onClick={() => setTab('settings')}
            className={`flex items-center justify-center gap-1.5 rounded-md py-1.5 text-xs font-medium transition ${
              tab === 'settings'
                ? 'bg-emerald-500/20 text-emerald-300 border border-emerald-500/30'
                : 'text-slate-400 hover:text-slate-200'
            }`}
          >
            <Settings className="w-3.5 h-3.5" /> Firebase
          </button>
        </nav>
      </header>

      <main className="flex-1 overflow-y-auto p-4 space-y-3.5">
        {errorMsg && (
          <div className="rounded-lg border border-rose-500/40 bg-rose-500/10 p-3 text-xs text-rose-200 flex items-start gap-2">
            <AlertTriangle className="w-4 h-4 text-rose-400 shrink-0 mt-0.5" />
            <span>{errorMsg}</span>
          </div>
        )}

        {statusBanner && (
          <div className="rounded-lg border border-emerald-500/40 bg-emerald-500/10 p-3 text-xs text-emerald-200 flex items-start gap-2">
            <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0 mt-0.5" />
            <span>{statusBanner}</span>
          </div>
        )}

        {tab === 'shield' && (
          <>
            {/* Masking Mode Selector */}
            <div className="rounded-xl border border-slate-800 bg-slate-900/50 p-2.5 space-y-1.5">
              <div className="flex items-center justify-between text-[11px]">
                <span className="font-semibold text-slate-300">Masking Style</span>
                <span className="text-slate-500">
                  {maskingStyle === 'context-rich'
                    ? 'Keeps domain/scale hints for smarter LLM answers'
                    : 'Pure tokens (best for exact emails & code)'}
                </span>
              </div>
              <div className="grid grid-cols-2 gap-1.5">
                <button
                  type="button"
                  onClick={() => handleToggleMaskingStyle('context-rich')}
                  className={`rounded-lg py-1.5 px-2 text-[11px] font-semibold border transition ${
                    maskingStyle === 'context-rich'
                      ? 'bg-emerald-500/20 border-emerald-500/50 text-emerald-300'
                      : 'bg-slate-950 border-slate-800 text-slate-400'
                  }`}
                >
                  Context-Rich (Recommended)
                </button>
                <button
                  type="button"
                  onClick={() => handleToggleMaskingStyle('exact')}
                  className={`rounded-lg py-1.5 px-2 text-[11px] font-semibold border transition ${
                    maskingStyle === 'exact'
                      ? 'bg-emerald-500/20 border-emerald-500/50 text-emerald-300'
                      : 'bg-slate-950 border-slate-800 text-slate-400'
                  }`}
                >
                  Exact Tokens Only
                </button>
              </div>
            </div>

            {!scanResult && !isScanning ? (
              <section className="rounded-xl border border-slate-800 bg-slate-900/60 p-5 text-center space-y-3">
                <div className="mx-auto h-10 w-10 rounded-full bg-emerald-500/10 border border-emerald-500/30 flex items-center justify-center text-emerald-400">
                  <ShieldCheck className="w-5 h-5" />
                </div>
                <div className="space-y-1">
                  <h2 className="text-sm font-semibold text-white">
                    Guard Armed on This Page
                  </h2>
                  <p className="text-xs text-slate-400 leading-relaxed">
                    Type directly in <strong>ChatGPT, Claude, Gemini</strong>, or any chatbox.
                    ZeroLeak intercepts leaks before sending, preserves safe context so answers
                    stay smart, and restores replies on your screen.
                  </p>
                </div>
                <a
                  href="https://zeroleak-hybrid-26.web.app"
                  target="_blank"
                  rel="noreferrer"
                  className="inline-flex items-center gap-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 px-3 py-1.5 text-xs font-medium text-emerald-300"
                >
                  Open Live Test Sandbox <ExternalLink className="w-3.5 h-3.5" />
                </a>
              </section>
            ) : (
              <>
                <section className="rounded-xl border border-slate-800 bg-slate-900/60 p-3.5 space-y-3">
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-xs font-bold uppercase tracking-wider text-emerald-400">
                      Step 1 • {activeHost || 'Active Chatbox'}
                    </span>
                    {scanResult && (
                      <span
                        className={`inline-flex items-center gap-1 rounded-full px-2 py-0.5 text-[10px] font-semibold border ${
                          scanResult.engine.mode === 'on-device'
                            ? 'bg-emerald-500/15 border-emerald-500/40 text-emerald-300'
                            : scanResult.engine.mode === 'cloud-fallback'
                              ? 'bg-sky-500/15 border-sky-500/40 text-sky-300'
                              : 'bg-amber-500/15 border-amber-500/40 text-amber-300'
                        }`}
                      >
                        {scanResult.engine.mode === 'cloud-fallback' ? (
                          <Cloud className="w-3 h-3" />
                        ) : (
                          <Cpu className="w-3 h-3" />
                        )}
                        {scanResult.engine.modelLabel}
                      </span>
                    )}
                  </div>

                  {isScanning && (
                    <p className="text-xs text-slate-400">
                      Scanning chatbox prompt locally...
                    </p>
                  )}

                  {scanResult && (
                    <>
                      {scanResult.leaks.length === 0 ? (
                        <div className="rounded-lg bg-emerald-500/10 border border-emerald-500/25 p-2.5 text-xs text-emerald-200">
                          No sensitive entities flagged in your current chatbox draft.
                        </div>
                      ) : (
                        <div className="space-y-1.5 max-h-40 overflow-y-auto pr-1">
                          {scanResult.leaks.map((leak) => (
                            <div
                              key={leak.id}
                              className="flex items-center justify-between gap-2 rounded-lg border border-slate-800 bg-slate-950/90 px-2.5 py-1.5 text-xs"
                            >
                              <div className="min-w-0">
                                <div className="flex items-center gap-1.5 flex-wrap">
                                  <span className="font-semibold text-rose-300 truncate max-w-[95px]">
                                    {leak.original}
                                  </span>
                                  <span className="text-slate-500">→</span>
                                  <code className="rounded bg-emerald-500/15 px-1.5 py-0.5 text-[11px] font-mono text-emerald-300 break-all">
                                    {leak.placeholder}
                                  </code>
                                </div>
                                <p className="text-[10px] text-slate-500 truncate">
                                  {leak.reason}
                                </p>
                              </div>
                              <button
                                type="button"
                                onClick={() => handleDismissLeak(leak.id)}
                                className="text-[10px] text-slate-400 hover:text-slate-200 shrink-0 px-1.5 py-0.5 rounded bg-slate-800"
                              >
                                Keep
                              </button>
                            </div>
                          ))}
                        </div>
                      )}

                      <div className="rounded-lg border border-slate-800 bg-slate-950 p-2.5 text-xs font-mono text-emerald-200 whitespace-pre-wrap">
                        {scanResult.maskedPrompt}
                      </div>

                      <button
                        type="button"
                        onClick={() =>
                          handleApplyAndSend(
                            scanResult.maskedPrompt,
                            scanResult.tokenMap,
                            true
                          )
                        }
                        className="w-full flex items-center justify-center gap-2 rounded-lg bg-emerald-500 hover:bg-emerald-400 text-slate-950 px-3 py-2 text-xs font-bold transition cursor-pointer"
                      >
                        <Send className="w-3.5 h-3.5" />
                        Mask & Send Now (100% Local)
                      </button>
                    </>
                  )}
                </section>

                {scanResult && policy.enableMosaicAudit && (
                  <section className="rounded-xl border border-sky-500/30 bg-sky-950/20 p-3.5 space-y-2.5">
                    <div className="flex items-center justify-between">
                      <span className="text-xs font-bold uppercase tracking-wider text-sky-300 flex items-center gap-1.5">
                        <Cloud className="w-3.5 h-3.5" /> Step 2 • Cloud Check & Rewrite
                      </span>
                      <span className="text-[10px] text-sky-400/80">Opt-In Only</span>
                    </div>

                    <p className="text-[11px] text-slate-300 leading-relaxed">
                      Send <strong>only the masked placeholders</strong> to Cloud Gemini to
                      check for indirect clues and optimize phrasing for maximum LLM accuracy?
                    </p>

                    <button
                      type="button"
                      disabled={isAuditing}
                      onClick={handleRunStep2CloudAudit}
                      className="w-full flex items-center justify-center gap-2 rounded-lg border border-sky-400/40 bg-sky-500/20 hover:bg-sky-500/30 disabled:opacity-50 px-3 py-2 text-xs font-semibold text-sky-200 transition cursor-pointer"
                    >
                      <Sparkles className="w-3.5 h-3.5" />
                      {isAuditing
                        ? 'Auditing Masked Draft in Cloud...'
                        : 'Allow Cloud Check & Rewrite'}
                    </button>

                    {cloudAudit && (
                      <div className="space-y-2.5 pt-2 border-t border-sky-500/20">
                        <div className="flex items-center justify-between text-xs">
                          <span className="text-slate-300">Re-identification Risk:</span>
                          <span
                            className={`px-2 py-0.5 rounded-full text-[10px] font-bold uppercase ${
                              cloudAudit.riskLevel === 'high'
                                ? 'bg-rose-500/20 text-rose-300'
                                : cloudAudit.riskLevel === 'medium'
                                  ? 'bg-amber-500/20 text-amber-300'
                                  : 'bg-emerald-500/20 text-emerald-300'
                            }`}
                          >
                            {cloudAudit.riskLevel} ({cloudAudit.latencyMs}ms)
                          </span>
                        </div>

                        {cloudAudit.reidentificationWarnings.length > 0 && (
                          <ul className="space-y-1 text-[11px] text-amber-200 bg-amber-500/10 border border-amber-500/25 rounded-lg p-2">
                            {cloudAudit.reidentificationWarnings.map((w, i) => (
                              <li key={i}>• {w}</li>
                            ))}
                          </ul>
                        )}

                        <div className="rounded-lg border border-sky-500/30 bg-slate-950 p-2.5 text-xs font-mono text-sky-100 whitespace-pre-wrap">
                          {cloudAudit.rewrittenMaskedPrompt}
                        </div>

                        <button
                          type="button"
                          onClick={() =>
                            handleApplyAndSend(
                              cloudAudit.rewrittenMaskedPrompt,
                              scanResult.tokenMap,
                              true
                            )
                          }
                          className="w-full flex items-center justify-center gap-2 rounded-lg bg-sky-400 hover:bg-sky-300 text-slate-950 px-3 py-2 text-xs font-bold transition cursor-pointer"
                        >
                          <Send className="w-3.5 h-3.5" />
                          Send Rewritten Masked Prompt
                        </button>
                      </div>
                    )}
                  </section>
                )}
              </>
            )}

            {/* Step 3 Armed Status + Live Restored Log */}
            <section className="rounded-xl border border-slate-800 bg-slate-900/40 px-3.5 py-2.5 space-y-2">
              <div className="flex items-center justify-between text-xs">
                <span className="flex items-center gap-1.5 text-purple-300 font-medium">
                  <Unlock className="w-3.5 h-3.5" />
                  {armedUniqueSecrets > 0
                    ? `${armedUniqueSecrets} secret(s) armed for auto-restore`
                    : 'Auto-restore ready for LLM replies'}
                </span>
                {armedUniqueSecrets > 0 && (
                  <button
                    type="button"
                    onClick={handleClearVault}
                    className="text-[11px] text-slate-400 hover:text-rose-300"
                  >
                    Clear
                  </button>
                )}
              </div>

              {restoredLog.length > 0 && (
                <div className="pt-1.5 border-t border-slate-800/80 space-y-1">
                  <span className="text-[10px] uppercase tracking-wider text-purple-400 font-semibold">
                    Recently Restored Locally
                  </span>
                  <div className="flex flex-wrap gap-1.5">
                    {restoredLog.map((item, idx) => (
                      <span
                        key={`${item.original}-${idx}`}
                        className="rounded-md bg-purple-500/15 border border-purple-500/30 px-2 py-0.5 text-[10px] text-purple-200"
                      >
                        {item.placeholder} → <strong>{item.original}</strong>
                      </span>
                    ))}
                  </div>
                </div>
              )}
            </section>
          </>
        )}

        {tab === 'watchlist' && (
          <div className="space-y-4">
            <section className="grid grid-cols-2 gap-2">
              <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-3">
                <div className="text-lg font-bold text-emerald-400">
                  {stats.totalSecretsMasked}
                </div>
                <div className="text-[11px] text-slate-400">Secrets Masked</div>
              </div>
              <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-3">
                <div className="text-lg font-bold text-purple-400">
                  {stats.responsesRestored}
                </div>
                <div className="text-[11px] text-slate-400">Replies Restored</div>
              </div>
              <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-3">
                <div className="text-lg font-bold text-sky-400">{stats.onDeviceScans}</div>
                <div className="text-[11px] text-slate-400">On-Device Scans</div>
              </div>
              <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-3">
                <div className="text-lg font-bold text-amber-400">{stats.cloudAudits}</div>
                <div className="text-[11px] text-slate-400">Opt-In Cloud Audits</div>
              </div>
            </section>

            <section className="rounded-xl border border-slate-800 bg-slate-900/60 p-3.5 space-y-3">
              <div>
                <h2 className="text-xs font-semibold text-white">Custom Secret Watchlist</h2>
                <p className="text-[11px] text-slate-400">
                  Always mask specific project codenames or clients locally (synced via
                  Firestore).
                </p>
              </div>

              <div className="flex gap-1.5">
                <input
                  type="text"
                  value={newKeyword}
                  onChange={(e) => setNewKeyword(e.target.value)}
                  placeholder="e.g. Infotech or Project Titan"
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
                  className="rounded-lg bg-emerald-500 hover:bg-emerald-400 px-2.5 py-1.5 text-slate-950"
                >
                  <Plus className="w-4 h-4" />
                </button>
              </div>

              <div className="space-y-1.5">
                {customRules.length === 0 ? (
                  <p className="text-[11px] text-slate-500">No custom rules yet.</p>
                ) : (
                  customRules.map((rule) => (
                    <div
                      key={rule.id}
                      className="flex items-center justify-between rounded-lg border border-slate-800 bg-slate-950 px-2.5 py-1.5 text-xs"
                    >
                      <div>
                        <span className="font-medium text-slate-100">{rule.keyword}</span>
                        <span className="ml-2 text-[10px] text-emerald-400 font-mono">
                          [{rule.category}]
                        </span>
                      </div>
                      <button
                        type="button"
                        onClick={() => handleDeleteRule(rule.id)}
                        className="text-slate-500 hover:text-rose-400"
                      >
                        <Trash2 className="w-3.5 h-3.5" />
                      </button>
                    </div>
                  ))
                )}
              </div>
            </section>
          </div>
        )}

        {tab === 'settings' && (
          <div className="space-y-4">
            <section className="rounded-xl border border-slate-800 bg-slate-900/60 p-3.5 space-y-2.5">
              <h2 className="text-xs font-semibold text-white">
                Chrome On-Device AI (Gemini Nano)
              </h2>
              <div className="flex items-center justify-between text-xs">
                <span className="text-slate-400">Browser Prompt API Status:</span>
                <span className="font-mono text-emerald-300">{nanoState}</span>
              </div>
              <button
                type="button"
                onClick={handleWarmUpNano}
                className="w-full rounded-lg bg-slate-800 hover:bg-slate-700 px-3 py-2 text-xs font-medium text-slate-100"
              >
                {warmupPct !== null
                  ? `Initializing On-Device Model (${warmupPct}%)...`
                  : 'Initialize / Download On-Device Gemini Nano'}
              </button>
            </section>

            <section className="rounded-xl border border-slate-800 bg-slate-900/60 p-3.5 space-y-2 text-xs">
              <h2 className="font-semibold text-white">Firebase Services</h2>
              <div className="flex justify-between">
                <span className="text-slate-400">Firebase Config:</span>
                <span className={isFirebaseConfigured() ? 'text-emerald-400' : 'text-amber-400'}>
                  {isFirebaseConfigured() ? 'Connected' : 'Missing .env.local'}
                </span>
              </div>
              <div className="flex justify-between">
                <span className="text-slate-400">Remote Config Cloud Model:</span>
                <span className="font-mono text-sky-300">{policy.cloudModelName}</span>
              </div>
              <div className="flex justify-between">
                <span className="text-slate-400">Remote Config Sensitivity:</span>
                <span className="font-mono text-slate-200">{policy.sensitivityLevel}</span>
              </div>
            </section>

            <section className="rounded-xl border border-slate-800 bg-slate-900/60 p-3.5 space-y-2.5 text-xs">
              <h2 className="font-semibold text-white">Firebase Auth (Sync Watchlist)</h2>
              {user ? (
                <div className="space-y-2">
                  <p className="text-emerald-300">
                    Signed in: {user.email || `Guest (${user.uid.slice(0, 8)}...)`}
                  </p>
                  <button
                    type="button"
                    onClick={logoutFirebase}
                    className="w-full rounded-lg bg-slate-800 hover:bg-slate-700 py-1.5 text-slate-200"
                  >
                    Sign Out
                  </button>
                </div>
              ) : (
                <div className="space-y-2">
                  <input
                    type="email"
                    value={authEmail}
                    onChange={(e) => setAuthEmail(e.target.value)}
                    placeholder="Email (optional)"
                    className="w-full rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs"
                  />
                  <input
                    type="password"
                    value={authPass}
                    onChange={(e) => setAuthPass(e.target.value)}
                    placeholder="Password (min 6 chars)"
                    className="w-full rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs"
                  />
                  <div className="grid grid-cols-2 gap-2">
                    <button
                      type="button"
                      onClick={() => loginWithEmail(authEmail, authPass)}
                      className="rounded-lg bg-emerald-500 hover:bg-emerald-400 py-1.5 font-semibold text-slate-950"
                    >
                      Email Sign-In
                    </button>
                    <button
                      type="button"
                      onClick={() => loginAnonymously()}
                      className="rounded-lg bg-slate-800 hover:bg-slate-700 py-1.5 text-slate-200"
                    >
                      Quick Guest Sync
                    </button>
                  </div>
                </div>
              )}
            </section>
          </div>
        )}
      </main>
    </div>
  );
}
