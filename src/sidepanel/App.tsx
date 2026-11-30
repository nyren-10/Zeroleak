import { useEffect, useRef, useState } from 'react';
import { ShieldCheck, ChevronDown, Bookmark, Radar, History } from 'lucide-react';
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

const engineNames: Record<AuditLogEntry['engineMode'], string> = {
  'on-device': 'On device',
  'cloud-fallback': 'Cloud fallback',
  'cloud-audit': 'Cloud check',
  'local-dom': 'Browser',
  'local-regex-only': 'Local rules',
};

export default function App() {
  const [stats, setStats] = useState<ProtectionStats>(DEFAULT_STATS);
  const [logs, setLogs] = useState<AuditLogEntry[]>([]);
  const [nanoState, setNanoState] = useState<string>('checking...');
  const [downloadError, setDownloadError] = useState('');
  const [warmupPct, setWarmupPct] = useState<number | null>(null);
  const [policy, setPolicy] = useState<RemotePolicyConfig>(DEFAULT_POLICY);
  const [uid, setUid] = useState<string | null>(null);
  const [strictLocal, setStrictLocal] = useState(false);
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
        'zeroleak_strict_local',
        'zeroleak_custom_rules',
      ])
      .then((res) => {
        if (res.zeroleak_stats) setStats({ ...DEFAULT_STATS, ...res.zeroleak_stats });
        if (Array.isArray(res.zeroleak_audit_logs)) setLogs(res.zeroleak_audit_logs);
        setStrictLocal(res.zeroleak_strict_local === true);
        if (Array.isArray(res.zeroleak_custom_rules)) {
          setCustomRules(res.zeroleak_custom_rules);
        }
      })
      .catch(() => {});

    const refreshVaultCount = async () => {
      const vaults = await chrome.storage.session.get(null);
      setArmedCount(Object.entries(vaults).reduce((sum, [key, map]) =>
        sum + (key.startsWith('zl_vault:') ? new Set(Object.values(map)).size : 0), 0));
    };
    void refreshVaultCount();
    chrome.storage.session.onChanged.addListener(refreshVaultCount);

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
      if (changes.zeroleak_strict_local) setStrictLocal(changes.zeroleak_strict_local.newValue === true);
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
      chrome.storage.session.onChanged.removeListener(refreshVaultCount);
      unsub();
    };
  }, []);

  const lastSyncedStats = useRef<ProtectionStats>(DEFAULT_STATS);

  // Sync anonymized stat deltas to Firestore when uid is present
  useEffect(() => {
    if (!uid) return;
    const prev = lastSyncedStats.current;
    const deltas: Partial<ProtectionStats> = {
      totalPromptsProtected: Math.max(0, stats.totalPromptsProtected - prev.totalPromptsProtected),
      totalSecretsMasked: Math.max(0, stats.totalSecretsMasked - prev.totalSecretsMasked),
      onDeviceScans: Math.max(0, stats.onDeviceScans - prev.onDeviceScans),
      cloudAudits: Math.max(0, stats.cloudAudits - prev.cloudAudits),
      responsesRestored: Math.max(0, stats.responsesRestored - prev.responsesRestored),
    };
    const hasDelta = Object.values(deltas).some((v) => (v || 0) > 0);
    if (!hasDelta) return;
    lastSyncedStats.current = { ...stats };
    incrementProtectionStats(uid, deltas);
  }, [uid, stats]);

  const handleEnableNano = async () => {
    setWarmupPct(0);
    setDownloadError('');
    const result = await warmUpOnDeviceModel(setWarmupPct);
    if (!result.ready) setDownloadError(result.message);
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
    <main className="panel">
      <header className="cover">
        <div className="masthead"><ShieldCheck size={21} aria-hidden="true" /><span>ZeroLeak</span></div>
        <h1>Privacy report</h1>
        <div className="paper-mark" aria-hidden="true"><i /><b /><span /></div>
        <dl className="headline-stats">
          <div><dt>Prompts protected</dt><dd>{stats.totalPromptsProtected.toLocaleString()}</dd></div>
          <div><dt>Secrets masked</dt><dd>{stats.totalSecretsMasked.toLocaleString()}</dd></div>
        </dl>
      </header>
      <section aria-labelledby="activity-title">
        <div className="section-heading">
          <h2 id="activity-title"><History size={17} aria-hidden="true" />Activity</h2>
          {logs.length > 0 && <button onClick={handleClearLogs}>Clear log</button>}
        </div>
        {logs.length === 0 ? (
          <p className="empty">Your next scan will appear here.</p>
        ) : (
          <ol className="journal">
            {logs.map(item => (
              <li key={item.id} data-engine={item.engineMode}>
                <div className="entry-meta"><time>{formatTime(item.timestamp)}</time><span>{item.host}</span></div>
                <p>{item.details}</p>
                <small>{engineNames[item.engineMode]} · {item.modelLabel}{item.latencyMs !== undefined && ` · ${item.latencyMs} ms`}</small>
                {!!item.tokensPreview?.length && <div className="tokens">{item.tokensPreview.slice(0, 5).map((token, i) => <code key={i}>{token}</code>)}</div>}
              </li>
            ))}
          </ol>
        )}
      </section>
      <section aria-labelledby="scanner-title">
        <h2 id="scanner-title"><Radar size={17} aria-hidden="true" />Scanner</h2>
        <dl className="scan-counts">
          <div><dt>Scans</dt><dd>{stats.totalScans.toLocaleString()}</dd></div>
          <div><dt>Cloud checks</dt><dd>{stats.cloudAudits.toLocaleString()}</dd></div>
          <div><dt>Replies restored</dt><dd>{stats.responsesRestored.toLocaleString()}</dd></div>
        </dl>
        <label className="local-setting">
          <input type="checkbox" checked={strictLocal} onChange={e => {
            void chrome.storage.local.set({ zeroleak_strict_local: e.target.checked });
          }} /> Strict Local
        </label>
        <p>{nanoState === 'checking...' ? 'Checking on-device availability…' : nanoState === 'available' ? 'Gemini Nano is available on this device.' : strictLocal ? 'Nano is unavailable. Scans use local rules and your watchlist.' : `Cloud fallback model: ${policy.fallbackModelName}`}</p>
        <div className="scan-key">
          <span>{stats.onDeviceScans} on device</span><span>{stats.cloudFallbackScans} cloud fallback</span><span>{stats.localGuardScans} rule-based</span>
        </div>
        {nanoState === 'downloadable' && <p><button onClick={handleEnableNano} disabled={warmupPct !== null}>{warmupPct === null ? 'Download Gemini Nano' : `Downloading… ${warmupPct}%`}</button></p>}
        {downloadError && <p role="status">{downloadError}</p>}
        <p className="vault">{armedCount} saved {armedCount === 1 ? 'replacement' : 'replacements'}
          {armedCount > 0 && <button onClick={async () => {
            const keys = await chrome.storage.session.getKeys();
            await chrome.storage.session.remove(keys.filter(key => key.startsWith('zl_vault:')));
            await chrome.storage.local.set({ zeroleak_vault_cleared: crypto.randomUUID() });
            setArmedCount(0);
          }}>Clear vault</button>}
        </p>
      </section>
      <section>
        <h2><button className="disclosure" aria-expanded={showWatchlist} onClick={() => setShowWatchlist(v => !v)}>
          <Bookmark size={17} aria-hidden="true" />Watchlist <span>{customRules.length}</span><ChevronDown size={16} />
        </button></h2>
        {showWatchlist && <>
          <form onSubmit={e => { e.preventDefault(); void handleAddRule(); }}>
            <label>Word or phrase<input value={newKeyword} onChange={e => setNewKeyword(e.target.value)} placeholder="e.g. Project Apollo" /></label>
            <div className="form-row"><label>Mask as<select value={newCategory} onChange={e => setNewCategory(e.target.value as LeakCategory)}>
              <option value="ORG">Organization</option><option value="PERSON">Person</option><option value="CUSTOM">Custom</option><option value="SECRET">Secret</option>
            </select></label><button className="add" disabled={!newKeyword.trim()}>Add term</button></div>
          </form>
          <ul className="rules">{customRules.map(rule => <li key={rule.id}><span>{rule.keyword} <small>{rule.category}</small></span>
            <button aria-label={`Remove ${rule.keyword}`} onClick={() => handleDeleteRule(rule.id)}>Remove</button></li>)}</ul>
        </>}
      </section>
    </main>
  );
}
