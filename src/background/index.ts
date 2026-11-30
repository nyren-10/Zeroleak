import type {
  AuditLogEntry,
  CustomRule,
  ExtensionMessage,
  LocalScanResult,
  ProtectionStats,
} from '../shared/types';

chrome.sidePanel
  .setPanelBehavior({ openPanelOnActionClick: true })
  .catch((err) => console.warn('[ZeroLeak] setPanelBehavior error:', err));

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

const vaultPrefix = (tabId: number) => 'zl_vault:' + tabId + ':';
chrome.tabs.onRemoved.addListener(async tabId => {
  const keys = await chrome.storage.session.getKeys();
  await chrome.storage.session.remove(keys.filter(key => key.startsWith(vaultPrefix(tabId))));
});

let creatingOffscreen: Promise<void> | null = null;

async function waitForOffscreenReady(): Promise<void> {
  for (let attempt = 0; attempt < 15; attempt++) {
    try {
      const pong = (await chrome.runtime.sendMessage({ type: 'OFFSCREEN_PING' })) as
        | { ok?: boolean }
        | undefined;
      if (pong?.ok) return;
    } catch {
      // Offscreen script still booting
    }
    await new Promise((r) => setTimeout(r, 60));
  }
}

async function ensureOffscreenDocument(): Promise<void> {
  const contexts = await chrome.runtime.getContexts({
    contextTypes: [chrome.runtime.ContextType.OFFSCREEN_DOCUMENT],
  });
  if (contexts.length > 0) return;
  if (creatingOffscreen) {
    await creatingOffscreen;
    await waitForOffscreenReady();
    return;
  }
  creatingOffscreen = chrome.offscreen
    .createDocument({
      url: 'offscreen.html',
      reasons: [chrome.offscreen.Reason.DOM_PARSER],
      justification: 'Execute Firebase AI Logic hybrid inference in background without requiring Side Panel open.',
    })
    .finally(() => {
      creatingOffscreen = null;
    });
  await creatingOffscreen;
  await waitForOffscreenReady();
}

function sendWithTimeout<T>(msg: unknown, timeoutMs: number): Promise<T> {
  return new Promise<T>((resolve, reject) => {
    const timer = setTimeout(
      () => reject(new Error('Request timed out — try again or send locally.')),
      timeoutMs
    );
    chrome.runtime.sendMessage(msg).then(
      (res) => {
        clearTimeout(timer);
        resolve(res as T);
      },
      (err) => {
        clearTimeout(timer);
        reject(err);
      }
    );
  });
}

async function appendAuditLog(entry: Omit<AuditLogEntry, 'id' | 'timestamp'>) {
  const res = await chrome.storage.local.get(['zeroleak_audit_logs']);
  const prev: AuditLogEntry[] = Array.isArray(res.zeroleak_audit_logs)
    ? res.zeroleak_audit_logs
    : [];
  const nextEntry: AuditLogEntry = {
    ...entry,
    id: `${Date.now()}-${Math.random().toString(36).slice(2, 7)}`,
    timestamp: Date.now(),
  };
  const updated = [nextEntry, ...prev].slice(0, 100);
  await chrome.storage.local.set({ zeroleak_audit_logs: updated });
}

async function applyStatsDelta(deltas: Partial<ProtectionStats>) {
  const res = await chrome.storage.local.get(['zeroleak_stats']);
  const prev: ProtectionStats = { ...DEFAULT_STATS, ...(res.zeroleak_stats || {}) };
  const updated: ProtectionStats = {
    totalScans: prev.totalScans + (deltas.totalScans || 0),
    onDeviceScans: prev.onDeviceScans + (deltas.onDeviceScans || 0),
    cloudFallbackScans: prev.cloudFallbackScans + (deltas.cloudFallbackScans || 0),
    localGuardScans: prev.localGuardScans + (deltas.localGuardScans || 0),
    totalPromptsProtected:
      prev.totalPromptsProtected + (deltas.totalPromptsProtected || 0),
    totalSecretsMasked: prev.totalSecretsMasked + (deltas.totalSecretsMasked || 0),
    cloudAudits: prev.cloudAudits + (deltas.cloudAudits || 0),
    responsesRestored: prev.responsesRestored + (deltas.responsesRestored || 0),
  };
  await chrome.storage.local.set({ zeroleak_stats: updated });
}

chrome.runtime.onMessage.addListener(
  (message: ExtensionMessage, sender, sendResponse) => {
    if (message.type === 'CAN_USE_CLOUD') {
      chrome.storage.local.get('zeroleak_strict_local')
        .then(stored => sendResponse(stored.zeroleak_strict_local !== true))
        .catch(() => sendResponse(false));
      return true;
    }
    if (message.type === 'LOAD_CHAT_VAULT' || message.type === 'SAVE_CHAT_VAULT') {
      if (sender.tab?.id === undefined) return false;
      const key = vaultPrefix(sender.tab.id) + sender.origin + ':' + message.chat;
      const result = message.type === 'LOAD_CHAT_VAULT'
        ? chrome.storage.session.get(key).then(stored => stored[key] || {})
        : chrome.storage.session.set({ [key]: message.tokenMap }).then(() => true);
      result.then(sendResponse).catch(() => sendResponse(null));
      return true;
    }
    if (message.type === 'OPEN_SIDEPANEL') {
      const tabId = sender.tab?.id;
      const windowId = sender.tab?.windowId;
      if (tabId !== undefined) {
        chrome.sidePanel
          .open({ tabId })
          .then(() => sendResponse({ ok: true }))
          .catch(async () => {
            if (windowId !== undefined) {
              await chrome.sidePanel.open({ windowId });
            }
            sendResponse({ ok: true });
          });
        return true;
      }
      sendResponse({ ok: false });
      return false;
    }

    if (message.type === 'RUN_STEP1_HYBRID') {
      (async () => {
        try {
          await ensureOffscreenDocument();
          const stored = await chrome.storage.local.get(['zeroleak_custom_rules', 'zeroleak_strict_local']);
          const customRules: CustomRule[] = Array.isArray(stored.zeroleak_custom_rules)
            ? stored.zeroleak_custom_rules
            : [];

          const resp = await sendWithTimeout<{
            ok: boolean;
            result?: LocalScanResult;
            error?: string;
          }>(
            {
              type: 'OFFSCREEN_STEP1_HYBRID',
              text: message.text,
              maskingStyle: message.maskingStyle,
              existingTokenMap: message.existingTokenMap,
              customRules,
              strictLocal: stored.zeroleak_strict_local === true,
              priority: message.priority || 'submit',
            } satisfies ExtensionMessage,
            35_000
          );

          if (resp?.ok && resp.result) {
            const r = resp.result;
            await applyStatsDelta({
              totalScans: 1,
              onDeviceScans: r.engine.mode === 'on-device' ? 1 : 0,
              cloudFallbackScans: r.engine.mode === 'cloud-fallback' ? 1 : 0,
              localGuardScans: r.engine.mode === 'local-regex-only' ? 1 : 0,
            });
            const baseDetail =
              r.leaks.length > 0
                ? `Flagged ${r.leaks.length} sensitive item(s) locally before send`
                : 'Scanned draft — no sensitive leaks detected';
            await appendAuditLog({
              host: message.host,
              step: 'step1-scan',
              engineMode: r.engine.mode,
              modelLabel: r.engine.modelLabel,
              secretsCount: r.leaks.length,
              latencyMs: r.engine.latencyMs,
              tokensPreview: r.leaks.map((l) => l.placeholder),
              details:
                r.engine.mode === 'local-regex-only' && r.engine.note
                  ? `${baseDetail} • ${r.engine.note}`
                  : baseDetail,
            });
          }
          sendResponse(resp);
        } catch (err) {
          sendResponse({
            ok: false,
            error: err instanceof Error ? err.message : 'Background AI scan failed',
          });
        }
      })();
      return true;
    }

    if (message.type === 'RUN_STEP2_CLOUD_AUDIT') {
      (async () => {
        try {
          if ((await chrome.storage.local.get('zeroleak_strict_local')).zeroleak_strict_local) {
            sendResponse({ ok: false, error: 'Cloud checks are off in Strict Local mode.' });
            return;
          }
          await ensureOffscreenDocument();
          const resp = await sendWithTimeout<{
            ok: boolean;
            audit?: {
              riskLevel: string;
              reidentificationWarnings: string[];
              rewrittenMaskedPrompt: string;
              modelUsed: string;
              latencyMs: number;
            };
            error?: string;
          }>(
            {
              type: 'OFFSCREEN_STEP2_CLOUD_AUDIT',
              maskedPrompt: message.maskedPrompt,
              tokenMap: message.tokenMap,
            } satisfies ExtensionMessage,
            18_000
          );

          if (resp?.ok && resp.audit) {
            await applyStatsDelta({ cloudAudits: 1 });
            await appendAuditLog({
              host: message.host,
              step: 'step2-cloud-audit',
              engineMode: 'cloud-audit',
              modelLabel: resp.audit.modelUsed,
              secretsCount: Object.keys(message.tokenMap).length,
              latencyMs: resp.audit.latencyMs,
              tokensPreview: Object.keys(message.tokenMap).slice(0, 6),
              details: `Opt-in Cloud Mosaic Audit (risk: ${resp.audit.riskLevel.toUpperCase()}) • Sent masked placeholders only`,
            });
          }
          sendResponse(resp);
        } catch (err) {
          sendResponse({
            ok: false,
            error: err instanceof Error ? err.message : 'Cloud audit failed',
          });
        }
      })();
      return true;
    }

    if (message.type === 'APPEND_AUDIT_LOG') {
      appendAuditLog(message.entry).then(() => sendResponse({ ok: true }));
      return true;
    }

    if (message.type === 'STATS_DELTA') {
      applyStatsDelta(message.deltas).then(() => sendResponse({ ok: true }));
      return true;
    }

    if (message.type === 'RESPONSE_RESTORED') {
      (async () => {
        await applyStatsDelta({ responsesRestored: message.count });
        await appendAuditLog({
          host: message.host || 'active tab',
          step: 'step3-restored',
          engineMode: 'local-dom',
          modelLabel: 'Local Vault Restore',
          secretsCount: message.count,
          tokensPreview: message.items?.map((i) => i.placeholder),
          details: `Auto-restored ${message.count} placeholder(s) back to original words on-screen`,
        });
        sendResponse({ ok: true });
      })();
      return true;
    }

    return false;
  }
);
