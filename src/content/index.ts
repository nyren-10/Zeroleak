import { runLocalRegexAndWatchlist } from '../ai/localRegex';
import { buildMaskedPrompt, restoreOriginalWords } from '../shared/masking';
import type {
  CloudAuditResult,
  CustomRule,
  DetectedLeak,
  ExtensionMessage,
  LocalScanResult,
  MaskingStyle,
} from '../shared/types';

const ALLOWED_CHAT_HOSTS = new Set([
  'chatgpt.com',
  'chat.openai.com',
  'gemini.google.com',
  'aistudio.google.com',
  'notebooklm.google.com',
  'claude.ai',
  'www.perplexity.ai',
  'perplexity.ai',
  'copilot.microsoft.com',
  'chat.deepseek.com',
  'grok.com',
  'poe.com',
  'chat.mistral.ai',
  'zeroleak-hybrid-26.web.app',
  'zeroleak-hybrid-26.firebaseapp.com',
  'localhost',
  '127.0.0.1',
]);

function isAllowedAiHost(): boolean {
  const host = window.location.hostname.toLowerCase();
  if (ALLOWED_CHAT_HOSTS.has(host)) return true;
  if (host === 'huggingface.co' && window.location.pathname.startsWith('/chat')) {
    return true;
  }
  return false;
}

const IS_ALLOWED_HOST = isAllowedAiHost();

let activeEditable: HTMLElement | null = null;
let lastSubmitButton: HTMLElement | null = null;
let tokenMap: Record<string, string> = {};
let customRules: CustomRule[] = [];
let maskingStyle: MaskingStyle = 'context-rich';
let latestScanCache: LocalScanResult | null = null;
let scanDebounce: number | undefined;
let restoreDebounce: number | undefined;
let isRestoringDom = false;
let approvedSend: { editable: HTMLElement; text: string } | null = null;
let strictLocal = false;
let chatGeneration = 0;
let route = location.href;
let draftId = crypto.randomUUID();
let vaultKey = '';
let vaultReady = false;
function isDraftRoute(pathname: string) {
  return /^\/(?:new|app|chat\/new)?\/?$/.test(pathname);
}

function conversationKey() {
  return isDraftRoute(location.pathname) ? draftId : location.href;
}

// Some sites assign the chat ID after the first send. Carry its vault only if the
// same submitted user turn remains mounted across that route change.
let firstSend: { text: string; turn: Element | null } | null = null;
const userTurnSelector = '[data-message-author-role="user"], [data-testid="user-message"], user-query';
function identifySubmittedTurn() {
  if (!firstSend || firstSend.turn) return;
  const turns = document.querySelectorAll(userTurnSelector);
  if (turns.length === 1 && turns[0].textContent?.includes(firstSend.text)) firstSend.turn = turns[0];
}

async function loadVault(carry?: { turn: Element; map: Record<string, string> }) {
  const generation = chatGeneration;
  const chat = conversationKey();
  const stored = await chrome.runtime.sendMessage({ type: 'LOAD_CHAT_VAULT', chat } satisfies ExtensionMessage).catch(() => null);
  if (generation !== chatGeneration) return;
  tokenMap = stored || {};
  vaultKey = chat;
  if (carry?.turn.isConnected && carry.turn.matches(userTurnSelector) && Object.keys(tokenMap).length === 0) {
    tokenMap = carry.map;
    void chrome.runtime.sendMessage({ type: 'SAVE_CHAT_VAULT', chat, tokenMap } satisfies ExtensionMessage).catch(() => {});
  }
  scheduleRestorePass();
  vaultReady = true;
}

let loadingVault = IS_ALLOWED_HOST ? loadVault() : Promise.resolve();

function syncConversation() {
  if (!IS_ALLOWED_HOST) return;
  if (location.href === route) return;
  const carry = isDraftRoute(new URL(route).pathname) && !isDraftRoute(location.pathname) && firstSend?.turn?.isConnected
    ? { turn: firstSend.turn, map: tokenMap } : undefined;
  firstSend = null;
  route = location.href;
  chatGeneration++;
  draftId = crypto.randomUUID();
  tokenMap = {};
  vaultKey = '';
  vaultReady = false;
  latestScanCache = null;
  activeEditable = null;
  lastSubmitButton = null;
  approvedSend = null;
  lastHybridTextSent = '';
  blockFollowUpClickUntil = 0;
  window.clearTimeout(scanDebounce);
  removeInterceptCard();
  loadingVault = loadVault(carry);
}
if (IS_ALLOWED_HOST) {
  window.addEventListener('pointerdown', () => { firstSend = null; }, true);
  window.addEventListener('popstate', () => { firstSend = null; syncConversation(); });
  window.addEventListener('hashchange', syncConversation);
  (window as Window & { navigation?: EventTarget }).navigation?.addEventListener('currententrychange', syncConversation);

  chrome.storage.local
    .get([
      'zeroleak_strict_local',
      'zeroleak_custom_rules',
      'zeroleak_masking_style',
    ])
    .then((res) => {
      strictLocal = res.zeroleak_strict_local === true;
      if (Array.isArray(res.zeroleak_custom_rules)) customRules = res.zeroleak_custom_rules;
      if (
        res.zeroleak_masking_style === 'exact' ||
        res.zeroleak_masking_style === 'context-rich'
      ) {
        maskingStyle = res.zeroleak_masking_style;
      }
    })
    .catch(() => {});
}

chrome.storage.onChanged.addListener((changes, areaName) => {
  if (!IS_ALLOWED_HOST || areaName !== 'local') return;
  if (changes.zeroleak_strict_local) {
    strictLocal = changes.zeroleak_strict_local.newValue === true;
    latestScanCache = null;
    lastHybridTextSent = '';
    removeInterceptCard();
  }
  if (changes.zeroleak_vault_cleared) {
    tokenMap = {};
    latestScanCache = null;
    removeInterceptCard();
  }
  if (Array.isArray(changes.zeroleak_custom_rules?.newValue)) {
    customRules = changes.zeroleak_custom_rules.newValue;
  }
  if (
    changes.zeroleak_masking_style?.newValue === 'exact' ||
    changes.zeroleak_masking_style?.newValue === 'context-rich'
  ) {
    maskingStyle = changes.zeroleak_masking_style.newValue;
  }

});

function isZeroLeakUi(el: EventTarget | null): boolean {
  if (!(el instanceof HTMLElement)) return false;
  return Boolean(
    el.closest('#zeroleak-floating-pill') ||
      el.closest('#zeroleak-toast') ||
      el.closest('#zeroleak-intercept-card')
  );
}

function isEligibleInput(el: EventTarget | null): el is HTMLElement {
  if (!(el instanceof HTMLElement)) return false;
  if (isZeroLeakUi(el)) return false;
  if (el instanceof HTMLTextAreaElement) return !el.readOnly && !el.disabled;
  if (el instanceof HTMLInputElement) {
    return (
      (el.type === 'text' || el.type === 'search' || !el.type) &&
      !el.readOnly &&
      !el.disabled &&
      el.offsetWidth > 180
    );
  }
  if (el.isContentEditable || el.getAttribute('role') === 'textbox') {
    return true;
  }
  return false;
}

function resolveEditableRoot(el: HTMLElement): HTMLElement {
  if (el instanceof HTMLTextAreaElement || el instanceof HTMLInputElement) return el;
  let curr: HTMLElement = el;
  while (curr.parentElement && curr.parentElement.isContentEditable) {
    curr = curr.parentElement;
  }
  return curr;
}

function isElementVisible(el: HTMLElement): boolean {
  if (!document.contains(el)) return false;
  const style = window.getComputedStyle(el);
  if (style.display === 'none' || style.visibility === 'hidden' || style.opacity === '0') {
    return false;
  }
  const rect = el.getBoundingClientRect();
  return rect.width > 0 && rect.height > 0;
}

function findBestEditable(preferred?: HTMLElement | null): HTMLElement | null {
  if (preferred && isElementVisible(preferred) && readInputText(preferred).trim().length > 0) {
    return preferred;
  }
  if (
    activeEditable &&
    isElementVisible(activeEditable) &&
    readInputText(activeEditable).trim().length > 0
  ) {
    return activeEditable;
  }

  const candidates = Array.from(
    document.querySelectorAll<HTMLElement>(
      '#prompt-textarea, div.ProseMirror, rich-textarea [contenteditable], [contenteditable], [role="textbox"], textarea'
    )
  ).filter((el) => !isZeroLeakUi(el) && isElementVisible(el));

  const nonEmpty = candidates.find((el) => readInputText(el).trim().length > 0);
  if (nonEmpty) return resolveEditableRoot(nonEmpty);
  return preferred || activeEditable || (candidates[0] ? resolveEditableRoot(candidates[0]) : null);
}

function readInputText(el: HTMLElement | null): string {
  if (!el) return '';
  const raw =
    el instanceof HTMLTextAreaElement || el instanceof HTMLInputElement
      ? el.value
      : el.innerText || el.textContent || '';
  return raw.replace(/[\u200B-\u200D\uFEFF]/g, '');
}

function writeInputText(el: HTMLElement, newText: string): void {
  el.focus();
  if (el instanceof HTMLTextAreaElement) {
    const setter = Object.getOwnPropertyDescriptor(
      window.HTMLTextAreaElement.prototype,
      'value'
    )?.set;
    if (setter) setter.call(el, newText);
    else el.value = newText;
    el.dispatchEvent(new Event('input', { bubbles: true }));
    el.dispatchEvent(new Event('change', { bubbles: true }));
    return;
  }

  if (el instanceof HTMLInputElement) {
    const setter = Object.getOwnPropertyDescriptor(
      window.HTMLInputElement.prototype,
      'value'
    )?.set;
    if (setter) setter.call(el, newText);
    else el.value = newText;
    el.dispatchEvent(new Event('input', { bubbles: true }));
    el.dispatchEvent(new Event('change', { bubbles: true }));
    return;
  }

  try {
    const selection = window.getSelection();
    const range = document.createRange();
    range.selectNodeContents(el);
    selection?.removeAllRanges();
    selection?.addRange(range);
    const inserted = document.execCommand('insertText', false, newText);
    if (!inserted || readInputText(el).trim() !== newText.trim()) {
      el.textContent = newText;
      el.dispatchEvent(
        new InputEvent('input', {
          bubbles: true,
          cancelable: true,
          inputType: 'insertReplacementText',
          data: newText,
        })
      );
      el.dispatchEvent(new Event('change', { bubbles: true }));
    }
  } catch {
    el.textContent = newText;
    el.dispatchEvent(new InputEvent('input', { bubbles: true, data: newText }));
    el.dispatchEvent(new Event('change', { bubbles: true }));
  }
}

function findSendButtonNear(editable: HTMLElement | null): HTMLElement | null {
  if (lastSubmitButton && isElementVisible(lastSubmitButton)) {
    return lastSubmitButton;
  }
  const selectors = [
    'button[data-testid="send-button"]',
    'button#composer-submit-button',
    'button[aria-label*="Send" i]',
    'button[aria-label*="Submit" i]',
    'button.send-button',
    'button[type="submit"]',
  ];
  for (const sel of selectors) {
    const btn = document.querySelector<HTMLElement>(sel);
    if (btn && !isZeroLeakUi(btn) && isElementVisible(btn)) return btn;
  }
  const container = editable?.closest('form, [class*="composer" i], [class*="input" i], div');
  if (container) {
    const buttons = Array.from(container.querySelectorAll<HTMLElement>('button, [role="button"]'));
    const sendBtn = buttons.find((b) => {
      if (isZeroLeakUi(b) || !isElementVisible(b)) return false;
      const txt = `${b.innerText || ''} ${b.getAttribute('aria-label') || ''} ${b.getAttribute('data-testid') || ''}`.toLowerCase();
      return txt.includes('send') || txt.includes('submit') || txt.includes('ask');
    });
    if (sendBtn) return sendBtn;
  }
  return null;
}

function isButtonEnabled(btn: HTMLElement): boolean {
  if ((btn as HTMLButtonElement).disabled) return false;
  if (btn.getAttribute('aria-disabled') === 'true') return false;
  return true;
}

function triggerProgrammaticSubmit(editable: HTMLElement | null) {
  if (!editable) return;
  const generation = chatGeneration;
  const text = readInputText(editable);
  blockFollowUpClickUntil = 0;
  // Give React/ProseMirror/Angular/Quill 140ms to flush the masked input state before clicking Send
  window.setTimeout(() => {
    syncConversation();
    if (generation !== chatGeneration || !editable.isConnected || readInputText(editable) !== text) return;
    approvedSend = { editable, text };
    try {
      const btn = findSendButtonNear(editable);
      if (btn && isButtonEnabled(btn)) {
        btn.click();
        identifySubmittedTurn();
        return;
      }

      if (editable) {
        const form = editable.closest('form');
        if (form) {
          form.requestSubmit();
          return;
        }
        editable.dispatchEvent(
          new KeyboardEvent('keydown', {
            key: 'Enter',
            code: 'Enter',
            keyCode: 13,
            which: 13,
            bubbles: true,
            cancelable: true,
          })
        );
      }
    } finally {
      approvedSend = null;
    }
  }, 140);
}

function removeInterceptCard() {
  document.getElementById('zeroleak-intercept-card')?.remove();
}

function escapeHtml(raw: string): string {
  return raw
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

function showInterceptCard(
  editable: HTMLElement,
  originalText: string,
  initialLeaks: DetectedLeak[],
  engineLabel: string,
  engineMode: 'on-device' | 'cloud-fallback' | 'local-regex-only',
  latencyMs: number,
  pendingAiRefine = false
) {
  removeInterceptCard();

  let currentStyle: MaskingStyle = maskingStyle;
  let activeLeaks = initialLeaks;
  let currentEngineLabel = engineLabel;
  let currentEngineMode = engineMode;
  let currentLatencyMs = latencyMs;
  let cloudApplied = false;

  const buildForStyle = (style: MaskingStyle) =>
    buildMaskedPrompt(
      originalText,
      activeLeaks.map((l) => ({
        original: l.original,
        category: l.category,
        reason: l.reason,
        contextHint: l.contextHint,
        source: l.source,
        confidence: l.confidence,
      })),
      tokenMap,
      style
    );

  let built = buildForStyle(currentStyle);

  const card = document.createElement('div');
  card.id = 'zeroleak-intercept-card';
  // Prevent host site focus traps or global pointer/key listeners from hijacking card clicks
  for (const evtName of ['pointerdown', 'mousedown', 'keydown']) {
    card.addEventListener(evtName, (ev) => ev.stopPropagation());
  }

  const header = document.createElement('div');
  header.className = 'zl-header';
  const renderHeader = (subLabel: string) => {
    header.innerHTML = `
      <strong>Review ${built.leaks.length} flagged ${built.leaks.length === 1 ? 'item' : 'items'}</strong>
      <small>${escapeHtml(subLabel)}</small>
    `;
  };
  renderHeader(
    pendingAiRefine ? `${currentEngineLabel} · Refining with Gemini Nano…` : currentEngineLabel
  );

  const chipsWrap = document.createElement('div');
  chipsWrap.className = 'zl-matches';

  const modeToggleRow = document.createElement('div');
  modeToggleRow.className = 'zl-mode';

  const styleLabel = document.createElement('span');
  const styleBtn = document.createElement('button');
  styleBtn.type = 'button';

  const preview = document.createElement('div');
  preview.className = 'zl-preview';

  const cloudResultBox = document.createElement('div');
  cloudResultBox.className = 'zl-result';
  cloudResultBox.style.display = 'none';

  const renderMaskState = () => {
    chipsWrap.innerHTML = '';
    for (const leak of built.leaks.slice(0, 6)) {
      const chip = document.createElement('span');
      chip.className = 'zl-match';
      chip.innerHTML = `${escapeHtml(leak.original)} → <code>${escapeHtml(leak.placeholder)}</code>`;
      chipsWrap.appendChild(chip);
    }
    styleLabel.textContent =
      currentStyle === 'context-rich'
        ? 'Draft with context'
        : 'Draft with exact tokens';
    styleBtn.textContent =
      currentStyle === 'context-rich' ? 'Use exact tokens' : 'Include context';
    preview.textContent = built.maskedPrompt;
  };

  styleBtn.addEventListener('click', () => {
    currentStyle = currentStyle === 'context-rich' ? 'exact' : 'context-rich';
    maskingStyle = currentStyle;
    chrome.storage.local.set({ zeroleak_masking_style: currentStyle });
    built = buildForStyle(currentStyle);
    renderMaskState();
  });

  modeToggleRow.appendChild(styleLabel);
  modeToggleRow.appendChild(styleBtn);
  renderMaskState();

  const actions = document.createElement('div');

  let activePromptToSend = () => built.maskedPrompt;

  const maskSendBtn = document.createElement('button');
  maskSendBtn.type = 'button';
  maskSendBtn.textContent = pendingAiRefine
    ? 'Send current draft (AI scanning…)'
    : 'Send masked draft';
  maskSendBtn.className = 'zl-send';

  const sameDraft = () => {
    syncConversation();
    return card.isConnected && editable.isConnected && readInputText(editable).trim() === originalText.trim();
  };
  const completeMaskAndSend = () => {
    if (!sameDraft()) { card.remove(); return; }
    const finalText = activePromptToSend();
    const target = findBestEditable(editable) || editable;
    tokenMap = { ...tokenMap, ...built.tokenMap };

    removeInterceptCard();
    writeInputText(target, finalText);
    createOrUpdatePill(0, true);
    if (isDraftRoute(location.pathname)) firstSend = { text: finalText, turn: null };
    triggerProgrammaticSubmit(target);

    try {
      if (vaultKey) chrome.runtime.sendMessage({ type: 'SAVE_CHAT_VAULT', chat: vaultKey, tokenMap } satisfies ExtensionMessage).catch(() => {});
      chrome.runtime
        .sendMessage({
          type: 'STATS_DELTA',
          deltas: {
            totalPromptsProtected: 1,
            totalSecretsMasked: built.leaks.length,
          },
        } satisfies ExtensionMessage)
        .catch(() => {});
      chrome.runtime
        .sendMessage({
          type: 'APPEND_AUDIT_LOG',
          entry: {
            host: window.location.hostname,
            step: 'step1-masked',
            engineMode: currentEngineMode,
            modelLabel: currentEngineLabel,
            secretsCount: built.leaks.length,
            latencyMs: currentLatencyMs,
            tokensPreview: built.leaks.map((l) => l.placeholder),
            details: `Sent ${built.leaks.length} masked ${built.leaks.length === 1 ? 'item' : 'items'} (${currentStyle})`,
          },
        } satisfies ExtensionMessage)
        .catch(() => {});
    } catch {
      // Extension context may be stale after manual reload; prompt still masked & sent
    }
  };

  maskSendBtn.addEventListener('click', (ev) => {
    ev.stopPropagation();
    completeMaskAndSend();
  });

  const secondaryRow = document.createElement('div');
  secondaryRow.className = 'zl-secondary';

  const cloudBtn = document.createElement('button');
  cloudBtn.type = 'button';
  cloudBtn.textContent = 'Check masked draft in cloud';

  cloudBtn.addEventListener('click', (ev) => {
    ev.stopPropagation();
    cloudBtn.disabled = true;
    cloudBtn.textContent = 'Checking draft…';

    let settled = false;
    const finishCloudCheck = (
      resp: { ok: boolean; audit?: CloudAuditResult; error?: string } | undefined
    ) => {
      if (settled) return;
      settled = true;
      window.clearTimeout(fallbackTimer);
      cloudBtn.disabled = false;

      if (!resp?.ok || !resp.audit) {
        cloudBtn.textContent = 'Retry cloud check';
        cloudResultBox.dataset.attention = 'true';
        cloudResultBox.style.display = 'block';
        cloudResultBox.innerHTML = `<span>${escapeHtml(resp?.error || 'Cloud check unavailable. You can still send the masked draft.')}</span>`;
        return;
      }

      const audit = resp.audit;
      cloudApplied = true;
      cloudResultBox.dataset.attention = String(audit.riskLevel !== 'low');
      activePromptToSend = () => audit.rewrittenMaskedPrompt;
      preview.textContent = audit.rewrittenMaskedPrompt;
      maskSendBtn.textContent = 'Send revised draft';
      cloudBtn.style.display = 'none';

      const warningsHtml =
        audit.reidentificationWarnings.length > 0
          ? `<div>• ${audit.reidentificationWarnings.map(escapeHtml).join('<br/>• ')}</div>`
          : '';
      cloudResultBox.style.display = 'block';
      cloudResultBox.innerHTML = `
        <div>
          <strong>Cloud check (${escapeHtml(audit.modelUsed)})</strong>
          <span>Risk: ${escapeHtml(audit.riskLevel)} (${audit.latencyMs}ms)</span>
        </div>
        ${warningsHtml}
      `;
    };

    const fallbackTimer = window.setTimeout(() => {
      finishCloudCheck({
        ok: false,
        error: 'Cloud check timed out. You can still send the masked draft locally.',
      });
    }, 20_000);

    try {
      chrome.runtime.sendMessage(
        {
          type: 'RUN_STEP2_CLOUD_AUDIT',
          maskedPrompt: built.maskedPrompt,
          tokenMap: built.tokenMap,
          host: window.location.hostname,
        } satisfies ExtensionMessage,
        (resp: { ok: boolean; audit?: CloudAuditResult; error?: string } | undefined) => {
          const err = chrome.runtime.lastError;
          if (err) {
            finishCloudCheck({
              ok: false,
              error: 'Extension updated — refresh this tab once, or send masked draft locally.',
            });
            return;
          }
          finishCloudCheck(resp);
        }
      );
    } catch {
      finishCloudCheck({
        ok: false,
        error: 'Extension reloaded — refresh this tab once to reconnect Cloud check.',
      });
    }
  });

  const allowBtn = document.createElement('button');
  allowBtn.type = 'button';
  allowBtn.textContent = 'Send original';
  allowBtn.addEventListener('click', (ev) => {
    ev.stopPropagation();
    if (!sameDraft()) { card.remove(); return; }
    const target = findBestEditable(editable) || editable;
    removeInterceptCard();
    triggerProgrammaticSubmit(target);
    try {
      chrome.runtime
        .sendMessage({
          type: 'APPEND_AUDIT_LOG',
          entry: {
            host: window.location.hostname,
            step: 'bypassed',
            engineMode,
            modelLabel: 'User Override',
            secretsCount: built.leaks.length,
            details: 'Sent the original draft',
          },
        } satisfies ExtensionMessage)
        .catch(() => {});
    } catch {
      // Ignore stale context
    }
  });

  if (!strictLocal) secondaryRow.appendChild(cloudBtn);
  secondaryRow.appendChild(allowBtn);
  actions.appendChild(maskSendBtn);
  actions.appendChild(secondaryRow);

  card.appendChild(header);
  card.appendChild(chipsWrap);
  card.appendChild(modeToggleRow);
  card.appendChild(preview);
  card.appendChild(cloudResultBox);
  card.appendChild(actions);
  document.documentElement.appendChild(card);

  // If opened from 0ms local guard before AI finished, silently refine with Gemini Nano / Hybrid AI live
  if (pendingAiRefine && originalText.trim().length >= 6) {
    try {
      chrome.runtime.sendMessage(
        {
          type: 'RUN_STEP1_HYBRID',
          text: originalText,
          host: window.location.hostname,
          maskingStyle: currentStyle,
          existingTokenMap: tokenMap,
          priority: 'submit',
        } satisfies ExtensionMessage,
        (resp: { ok: boolean; result?: LocalScanResult } | undefined) => {
          if (chrome.runtime.lastError || !document.contains(card) || cloudApplied) {
            if (document.contains(card) && !cloudApplied) {
              maskSendBtn.textContent = 'Send masked draft';
              renderHeader(currentEngineLabel);
            }
            return;
          }
          if (!resp?.ok || !resp.result) {
            maskSendBtn.textContent = 'Send masked draft';
            renderHeader(currentEngineLabel);
            return;
          }
          const aiRes = resp.result;
          latestScanCache = aiRes;
          currentEngineLabel = aiRes.engine.modelLabel;
          currentEngineMode = aiRes.engine.mode;
          currentLatencyMs = aiRes.engine.latencyMs;
          if (aiRes.leaks.length > 0) {
            activeLeaks = aiRes.leaks;
            built = buildForStyle(currentStyle);
            renderMaskState();
          }
          maskSendBtn.textContent = cloudApplied ? 'Send revised draft' : 'Send masked draft';
          renderHeader(
            aiRes.engine.mode === 'local-regex-only' && aiRes.engine.note
              ? `${currentEngineLabel} · ${aiRes.engine.note}`
              : currentEngineLabel
          );
        }
      );
    } catch {
      maskSendBtn.textContent = 'Send masked draft';
      renderHeader(currentEngineLabel);
    }
  }
}

function showPendingAiScanCard(editable: HTMLElement, text: string) {
  removeInterceptCard();

  const card = document.createElement('div');
  card.id = 'zeroleak-intercept-card';
  for (const evtName of ['pointerdown', 'mousedown', 'keydown']) {
    card.addEventListener(evtName, (ev) => ev.stopPropagation());
  }

  const header = document.createElement('div');
  header.className = 'zl-header';
  header.innerHTML = `
    <strong>Scanning draft…</strong>
    <small>Checking locally with Gemini Nano AI before send</small>
  `;

  const row = document.createElement('div');
  row.className = 'zl-secondary';
  const skipBtn = document.createElement('button');
  skipBtn.type = 'button';
  skipBtn.textContent = 'Send without waiting';
  let cancelled = false;
  skipBtn.addEventListener('click', (ev) => {
    ev.stopPropagation();
    cancelled = true;
    removeInterceptCard();
    triggerProgrammaticSubmit(editable);
  });
  row.appendChild(skipBtn);

  card.appendChild(header);
  card.appendChild(row);
  document.documentElement.appendChild(card);

  let settled = false;
  const finish = (
    res: LocalScanResult | null,
    explicitlyClean: boolean,
    errMsg?: string
  ) => {
    syncConversation();
    if (settled || cancelled) return;
    settled = true;
    window.clearTimeout(timer);
    if (!document.contains(card) || readInputText(editable).trim() !== text) return;

    if (res && res.leaks.length > 0) {
      showInterceptCard(
        editable,
        text,
        res.leaks,
        res.engine.modelLabel,
        res.engine.mode,
        res.engine.latencyMs,
        false
      );
      return;
    }

    if (explicitlyClean) {
      removeInterceptCard();
      triggerProgrammaticSubmit(editable);
      return;
    }

    // Never silently send unmasked text on timeout or error — let the user decide!
    header.innerHTML = `
      <strong>AI scan paused</strong>
      <small>${escapeHtml(errMsg || 'On-device AI took too long. Send anyway or retry.')}</small>
    `;
    skipBtn.textContent = 'Send original anyway';
  };

  const timer = window.setTimeout(
    () => finish(null, false, 'AI scan timed out after 36s.'),
    36_000
  );
  try {
    chrome.runtime.sendMessage(
      {
        type: 'RUN_STEP1_HYBRID',
        text,
        host: window.location.hostname,
        maskingStyle,
        existingTokenMap: tokenMap,
        priority: 'submit',
      } satisfies ExtensionMessage,
      (resp: { ok: boolean; result?: LocalScanResult; error?: string } | undefined) => {
        if (chrome.runtime.lastError) {
          finish(null, false, 'Extension updated — refresh this tab or click Send original.');
          return;
        }
        if (!resp?.ok || !resp.result) {
          finish(null, false, resp?.error || 'Could not complete AI check.');
          return;
        }
        if (!card.isConnected || readInputText(editable).trim() !== text) return;
        latestScanCache = resp.result;
        finish(resp.result, resp.result.leaks.length === 0);
      }
    );
  } catch {
    finish(null, false, 'Extension reloaded — refresh this tab once.');
  }
}

function createOrUpdatePill(quickCount: number, hasText: boolean) {
  let pill = document.getElementById('zeroleak-floating-pill') as HTMLButtonElement | null;
  if (!pill) {
    pill = document.createElement('button');
    pill.id = 'zeroleak-floating-pill';
    pill.type = 'button';

    pill.addEventListener('click', (ev) => {
      ev.stopPropagation();
      try {
        chrome.runtime
          .sendMessage({ type: 'OPEN_SIDEPANEL' } satisfies ExtensionMessage)
          .catch(() => {});
      } catch {
        // Ignore stale extension context
      }
    });

    document.documentElement.appendChild(pill);
  }

  const contextAlive = typeof chrome !== 'undefined' && Boolean(chrome.runtime?.id);
  if (!contextAlive) {
    pill.dataset.alert = 'true';
    pill.title = 'ZeroLeak was updated — refresh this tab (Ctrl+R) to reconnect AI';
    pill.textContent = 'ZeroLeak updated · Refresh tab';
    return;
  }

  pill.dataset.alert = String(quickCount > 0);
  pill.title = 'Open ZeroLeak activity';
  pill.textContent = quickCount > 0
    ? `ZeroLeak · ${quickCount} flagged`
    : hasText ? 'ZeroLeak · Guard on' : 'ZeroLeak activity';
}

function showRestoreToast(count: number) {
  let toast = document.getElementById('zeroleak-toast');
  if (!toast) {
    toast = document.createElement('div');
    toast.id = 'zeroleak-toast';
    document.documentElement.appendChild(toast);
  }
  toast.textContent = `Restored ${count} secret${count > 1 ? 's' : ''} locally`;
  toast.style.opacity = '1';
  window.setTimeout(() => {
    if (toast) toast.style.opacity = '0';
  }, 3200);
}

function tryInterceptPromptSubmission(e: Event, editable: HTMLElement | null): boolean {
  syncConversation();
  if (!editable) return false;
  if (approvedSend?.editable === editable && approvedSend.text === readInputText(editable)) return false;
  const text = readInputText(editable).trim();
  if (!text) return false;
  if (!vaultReady) {
    e.preventDefault();
    e.stopImmediatePropagation();
    const generation = chatGeneration;
    void loadingVault.then(() => {
      if (generation === chatGeneration && editable.isConnected && readInputText(editable).trim() === text &&
          !document.getElementById('zeroleak-intercept-card')) {
        if (!tryInterceptPromptSubmission(new Event('submit'), editable)) triggerProgrammaticSubmit(editable);
      }
    });
    return true;
  }

  const isCacheForThisText =
    latestScanCache !== null && latestScanCache.originalPrompt.trim() === text;

  if (isCacheForThisText && latestScanCache && latestScanCache.leaks.length > 0) {
    e.preventDefault();
    e.stopImmediatePropagation();
    showInterceptCard(
      editable,
      text,
      latestScanCache.leaks,
      latestScanCache.engine.modelLabel,
      latestScanCache.engine.mode,
      latestScanCache.engine.latencyMs,
      false
    );
    return true;
  }

  const start = performance.now();
  const candidates = runLocalRegexAndWatchlist(text, customRules);
  if (candidates.length > 0) {
    const { maskedPrompt, leaks } = buildMaskedPrompt(
      text,
      candidates,
      tokenMap,
      maskingStyle
    );
    if (leaks.length > 0 && maskedPrompt !== text) {
      e.preventDefault();
      e.stopImmediatePropagation();
      const ms = Math.max(1, Math.round(performance.now() - start));
      showInterceptCard(
        editable,
        text,
        leaks,
        'Offline Regex & Watchlist Guard',
        'local-regex-only',
        ms,
        !isCacheForThisText
      );
      return true;
    }
  }

  // If 0ms regex didn't flag anything and AI hasn't scanned this draft yet, pause briefly for Gemini Nano AI check
  if (!isCacheForThisText && text.length >= 6) {
    e.preventDefault();
    e.stopImmediatePropagation();
    showPendingAiScanCard(editable, text);
    return true;
  }

  return false;
}

function isButtonNearEditable(btn: HTMLElement, editable: HTMLElement): boolean {
  let parent: HTMLElement | null = editable;
  for (let i = 0; i < 14 && parent; i++) {
    if (parent.contains(btn)) return true;
    parent = parent.parentElement;
  }
  return false;
}

function findEditableNearButton(btn: HTMLElement): HTMLElement | null {
  let parent: HTMLElement | null = btn.parentElement;
  for (let i = 0; i < 14 && parent; i++) {
    const inside = Array.from(
      parent.querySelectorAll<HTMLElement>(
        '#prompt-textarea, div.ProseMirror, rich-textarea [contenteditable], [contenteditable], [role="textbox"], textarea'
      )
    ).filter((el) => !isZeroLeakUi(el) && isElementVisible(el));
    const nonEmpty = inside.find((el) => readInputText(el).trim().length > 0);
    if (nonEmpty) return resolveEditableRoot(nonEmpty);
    parent = parent.parentElement;
  }
  return null;
}

const EXCLUDED_BUTTON_WORDS_RE =
  /\b(?:mic|microphone|voice|attach|upload|file|plus|stop|cancel|delete|remove|close|copy|edit|share|tools|menu|model|dropdown)\b/i;

function isLikelySendButton(btn: HTMLElement, editable: HTMLElement): boolean {
  // Never intercept buttons inside modals, dialogs, dropdown menus, nav bars, or headers
  if (
    btn.closest(
      '[role="dialog"], [role="alertdialog"], [aria-modal="true"], [role="menu"], nav, aside, header'
    )
  ) {
    return false;
  }

  // Check semantic labels separately from CSS className so utility classes like "model-submit" don't suppress real Send buttons
  const semanticLabel = `${btn.innerText || ''} ${btn.getAttribute('aria-label') || ''} ${btn.getAttribute('data-testid') || ''} ${btn.getAttribute('title') || ''}`;
  if (EXCLUDED_BUTTON_WORDS_RE.test(semanticLabel)) {
    return false;
  }
  const lowerSemantic = semanticLabel.toLowerCase();
  if (
    lowerSemantic.includes('send') ||
    lowerSemantic.includes('submit') ||
    btn.getAttribute('type') === 'submit' ||
    btn.id === 'composer-submit-button'
  ) {
    return true;
  }

  // Fallback for icon-only Send buttons inside the same composer wrapper on the right side
  if (EXCLUDED_BUTTON_WORDS_RE.test(String(btn.className || ''))) {
    return false;
  }
  if (!isButtonNearEditable(btn, editable)) {
    return false;
  }
  const hasSvg = Boolean(btn.querySelector('svg, mat-icon'));
  const txt = (btn.innerText || '').trim();
  if (hasSvg && txt.length === 0) {
    const btnRect = btn.getBoundingClientRect();
    const edRect = editable.getBoundingClientRect();
    return btnRect.left >= edRect.left + edRect.width * 0.45;
  }
  return false;
}

let blockFollowUpClickUntil = 0;

function findButtonFromEvent(e: Event): HTMLElement | null {
  const path = typeof e.composedPath === 'function' ? e.composedPath() : [];
  for (const node of path) {
    if (node instanceof HTMLElement) {
      if (node.tagName === 'BUTTON' || node.getAttribute('role') === 'button') {
        return node;
      }
    }
  }
  const target = e.target instanceof HTMLElement ? e.target : null;
  return target?.closest('button, [role="button"]') as HTMLElement | null;
}

function findEditableFromEvent(e: Event): HTMLElement | null {
  const path = typeof e.composedPath === 'function' ? e.composedPath() : [];
  for (const node of path) {
    if (isEligibleInput(node)) {
      return resolveEditableRoot(node);
    }
  }
  return null;
}

if (IS_ALLOWED_HOST) {
  window.addEventListener(
    'keydown',
    (e) => {
      if (e.key !== 'Enter' || e.shiftKey || e.altKey) return;
      if (e.isComposing) return;
      const fromEvent = findEditableFromEvent(e);
      const editable = findBestEditable(fromEvent);
      if (!editable) return;
      if (fromEvent) activeEditable = editable;
      // Only intercept Enter if focus is actually inside an eligible prompt input
      if (!fromEvent && !editable.contains(document.activeElement)) return;
      tryInterceptPromptSubmission(e, editable);
    },
    true
  );
}

function handlePointerOrClickSend(e: Event) {
  if (!IS_ALLOWED_HOST) return;
  if (isZeroLeakUi(e.target)) return;
  if (e.type === 'click' && Date.now() < blockFollowUpClickUntil) {
    e.preventDefault();
    e.stopImmediatePropagation();
    return;
  }

  const btn = findButtonFromEvent(e);
  if (!btn || isZeroLeakUi(btn)) return;

  const editable = findEditableNearButton(btn) || findBestEditable();
  if (!editable) return;
  if (!isLikelySendButton(btn, editable)) return;

  lastSubmitButton = btn;
  const intercepted = tryInterceptPromptSubmission(e, editable);
  if (intercepted && (e.type === 'pointerdown' || e.type === 'mousedown')) {
    blockFollowUpClickUntil = Date.now() + 800;
  }
}

if (IS_ALLOWED_HOST) {
  window.addEventListener('pointerdown', handlePointerOrClickSend, true);
  window.addEventListener('mousedown', handlePointerOrClickSend, true);
  window.addEventListener('click', handlePointerOrClickSend, true);

  window.addEventListener(
    'submit',
    (e) => {
      const form = e.target instanceof HTMLFormElement ? e.target : null;
      if (!form || isZeroLeakUi(form)) return;
      if (form.closest('[role="dialog"], [role="alertdialog"], [aria-modal="true"]')) return;
      const innerEditable = form.querySelector<HTMLElement>(
        'textarea, [contenteditable], [role="textbox"], input[type="text"]'
      );
      if (!innerEditable) return;
      const editable = findBestEditable(innerEditable);
      if (!editable || !form.contains(editable)) return;
      tryInterceptPromptSubmission(e, editable);
    },
    true
  );
}

let lastHybridTextSent = '';

function processEditableActivity(editable: HTMLElement | null) {
  syncConversation();
  if (!editable) return;
  activeEditable = editable;
  const text = readInputText(activeEditable);
  const quickHits = text.trim() ? runLocalRegexAndWatchlist(text, customRules) : [];
  createOrUpdatePill(quickHits.length, text.trim().length > 0);

  window.clearTimeout(scanDebounce);
  scanDebounce = window.setTimeout(() => {
    if (!activeEditable || typeof chrome === 'undefined' || !chrome.runtime?.id) return;
    const latestText = readInputText(activeEditable).trim();
    if (!latestText || latestText.length < 16 || latestText === lastHybridTextSent) return;
    lastHybridTextSent = latestText;
    const generation = chatGeneration;
    const localMode = strictLocal;

    try {
      chrome.runtime
        .sendMessage({
          type: 'RUN_STEP1_HYBRID',
          text: latestText,
          host: window.location.hostname,
          maskingStyle,
          existingTokenMap: tokenMap,
          priority: 'live',
        } satisfies ExtensionMessage)
        .then(resp => {
          if (generation === chatGeneration && localMode === strictLocal && resp?.ok &&
              readInputText(activeEditable).trim() === latestText) latestScanCache = resp.result;
        })
        .catch(() => {});
    } catch {
      // Ignore stale extension context
    }
  }, 1600);
}

function handleInputActivity(e: Event) {
  if (!IS_ALLOWED_HOST) return;
  processEditableActivity(findEditableFromEvent(e));
}

if (IS_ALLOWED_HOST) {
  window.addEventListener('focusin', handleInputActivity, true);
  window.addEventListener('input', handleInputActivity, true);
  window.addEventListener(
    'paste',
    (e) => {
      const editable = findEditableFromEvent(e);
      window.setTimeout(() => processEditableActivity(editable), 50);
    },
    true
  );
}

function isInsideEditableOrUi(node: Node): boolean {
  const el = node instanceof HTMLElement ? node : node.parentElement;
  if (!el) return true;
  if (isZeroLeakUi(el)) return true;
  if (
    el.closest(
      'textarea, input, [contenteditable="true"], [data-zeroleak-keep-masked="true"], user-query, .user-query-container, [data-message-author-role="user"], [data-testid="user-message"], nav, aside, header'
    )
  ) {
    return true;
  }
  return false;
}

const ASSISTANT_RESPONSE_SELECTORS = [
  'model-response',
  '.model-response-text',
  'message-content',
  '[data-message-author-role="assistant"]',
  '.font-claude-message',
  '[data-testid="assistant-message"]',
  '[data-zeroleak-output="true"]',
].join(', ');

function getRestoreContainers(): HTMLElement[] {
  const explicit = Array.from(
    document.querySelectorAll<HTMLElement>(ASSISTANT_RESPONSE_SELECTORS)
  );
  if (explicit.length > 0) return explicit;
  // On non-chat pages, only scan <main> or <article> (never body-wide nav/sidebar/title)
  const mainRoots = Array.from(document.querySelectorAll<HTMLElement>('main, article'));
  return mainRoots;
}

let lastRestoreSignature = '';
let lastRestoreLoggedAt = 0;

function escapeRegExpLocal(str: string): string {
  return str.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function restoreSplitTextNodesInElement(
  el: HTMLElement,
  entries: Array<[string, string]>,
  restoredItemsMap: Map<string, { placeholder: string; original: string; restoredAt: number }>
): number {
  let count = 0;

  for (let pass = 0; pass < 25; pass++) {
    const walker = document.createTreeWalker(el, NodeFilter.SHOW_TEXT);
    const segments: Array<{ node: Text; start: number; end: number }> = [];
    let fullText = '';
    let n = walker.nextNode();
    while (n) {
      if (n instanceof Text && !isInsideEditableOrUi(n)) {
        const val = n.nodeValue || '';
        if (val.length > 0) {
          segments.push({ node: n, start: fullText.length, end: fullText.length + val.length });
          fullText += val;
        }
      }
      n = walker.nextNode();
    }

    if (!fullText.includes('[')) break;

    let replacedThisPass = false;
    for (const [placeholder, original] of entries) {
      const regex = new RegExp(escapeRegExpLocal(placeholder), 'i');
      const match = regex.exec(fullText);
      if (!match) continue;

      const mStart = match.index;
      const mEnd = mStart + match[0].length;
      const overlapping = segments.filter((s) => s.end > mStart && s.start < mEnd);
      if (overlapping.length === 0) continue;

      overlapping.forEach((seg, idx) => {
        const curVal = seg.node.nodeValue || '';
        const localStart = Math.max(0, mStart - seg.start);
        const localEnd = Math.min(curVal.length, mEnd - seg.start);

        if (idx === 0 && overlapping.length === 1) {
          seg.node.nodeValue = curVal.slice(0, localStart) + original + curVal.slice(localEnd);
        } else if (idx === 0) {
          seg.node.nodeValue = curVal.slice(0, localStart) + original;
        } else if (idx === overlapping.length - 1) {
          seg.node.nodeValue = curVal.slice(localEnd);
        } else {
          seg.node.nodeValue = '';
        }
      });

      count += 1;
      restoredItemsMap.set(original, { placeholder, original, restoredAt: Date.now() });
      replacedThisPass = true;
      break;
    }

    if (!replacedThisPass) break;
  }

  return count;
}

function runRestorePass() {
  syncConversation();
  if (isRestoringDom) return;
  if (Object.keys(tokenMap).length === 0 || !document.body) return;

  const containers = getRestoreContainers();
  if (containers.length === 0) return;

  isRestoringDom = true;
  let totalRestored = 0;
  const restoredItemsMap = new Map<
    string,
    { placeholder: string; original: string; restoredAt: number }
  >();

  try {
    const nodesToUpdate: Array<{ node: Text; newValue: string }> = [];
    const entries = Object.entries(tokenMap).sort((a, b) => b[0].length - a[0].length);

    for (const root of containers) {
      if (isInsideEditableOrUi(root)) continue;
      // Pass 1: fast single-node replacement
      const walker = document.createTreeWalker(root, NodeFilter.SHOW_TEXT);
      let current = walker.nextNode();
      while (current) {
        if (current instanceof Text && current.nodeValue && current.nodeValue.includes('[')) {
          if (!isInsideEditableOrUi(current)) {
            const { restoredText, restoredCount, restoredItems } = restoreOriginalWords(
              current.nodeValue,
              tokenMap
            );
            if (restoredCount > 0 && restoredText !== current.nodeValue) {
              nodesToUpdate.push({ node: current, newValue: restoredText });
              totalRestored += restoredCount;
              for (const item of restoredItems) {
                restoredItemsMap.set(item.original, item);
              }
            }
          }
        }
        current = walker.nextNode();
      }
    }

    for (const item of nodesToUpdate) {
      item.node.nodeValue = item.newValue;
    }

    // Pass 2: stitch across split <span> nodes (e.g. ChatGPT <pre><code> blocks)
    for (const root of containers) {
      if (isInsideEditableOrUi(root)) continue;
      const blocks = Array.from(
        root.querySelectorAll<HTMLElement>('pre, code, p, li, td, th, blockquote')
      );
      const targets = blocks.length > 0 ? blocks : [root];
      for (const block of targets) {
        if (isInsideEditableOrUi(block)) continue;
        if ((block.textContent || '').includes('[')) {
          totalRestored += restoreSplitTextNodesInElement(block, entries, restoredItemsMap);
        }
      }
    }

    if (totalRestored > 0) {
      const sig = Array.from(restoredItemsMap.keys()).sort().join('|');
      const now = Date.now();
      if (sig !== lastRestoreSignature || now - lastRestoreLoggedAt > 8000) {
        lastRestoreSignature = sig;
        lastRestoreLoggedAt = now;
        showRestoreToast(totalRestored);
        chrome.runtime
          .sendMessage({
            type: 'RESPONSE_RESTORED',
            count: totalRestored,
            host: window.location.hostname,
            items: Array.from(restoredItemsMap.values()),
          } satisfies ExtensionMessage)
          .catch(() => {});
      }
    }
  } finally {
    isRestoringDom = false;
  }
}

function scheduleRestorePass() {
  window.clearTimeout(restoreDebounce);
  restoreDebounce = window.setTimeout(runRestorePass, 1100);
}

const domObserver = new MutationObserver(() => {
  syncConversation();
  identifySubmittedTurn();
  if (isRestoringDom || Object.keys(tokenMap).length === 0) return;
  scheduleRestorePass();
});

if (IS_ALLOWED_HOST && document.body) {
  domObserver.observe(document.body, {
    childList: true,
    subtree: true,
    characterData: true,
  });
}
