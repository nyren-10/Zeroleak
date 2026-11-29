import { runLocalRegexAndWatchlist } from '../ai/localRegex';
import { buildMaskedPrompt, restoreOriginalWords } from '../shared/masking';
import type {
  CustomRule,
  DetectedLeak,
  ExtensionMessage,
  LocalScanResult,
  MaskingStyle,
} from '../shared/types';

let activeEditable: HTMLElement | null = null;
let lastSubmitButton: HTMLElement | null = null;
let tokenMap: Record<string, string> = {};
let customRules: CustomRule[] = [];
let maskingStyle: MaskingStyle = 'context-rich';
let latestScanCache: LocalScanResult | null = null;
let scanDebounce: number | undefined;
let restoreDebounce: number | undefined;
let isRestoringDom = false;
let bypassNextSend = false;

chrome.storage.local
  .get([
    'zeroleak_token_map',
    'zeroleak_custom_rules',
    'zeroleak_masking_style',
    'zeroleak_latest_scan',
  ])
  .then((res) => {
    if (res.zeroleak_token_map) tokenMap = res.zeroleak_token_map;
    if (Array.isArray(res.zeroleak_custom_rules)) customRules = res.zeroleak_custom_rules;
    if (res.zeroleak_masking_style === 'exact' || res.zeroleak_masking_style === 'context-rich') {
      maskingStyle = res.zeroleak_masking_style;
    }
    if (res.zeroleak_latest_scan) latestScanCache = res.zeroleak_latest_scan;
  })
  .catch(() => {});

chrome.storage.onChanged.addListener((changes, areaName) => {
  if (areaName !== 'local') return;
  if (changes.zeroleak_token_map?.newValue) {
    tokenMap = changes.zeroleak_token_map.newValue;
    scheduleRestorePass();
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
  if (changes.zeroleak_latest_scan?.newValue) {
    latestScanCache = changes.zeroleak_latest_scan.newValue;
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
  if (el.isContentEditable || el.getAttribute('contenteditable') === 'true') {
    return true;
  }
  const editableParent = el.closest('[contenteditable="true"]');
  return editableParent instanceof HTMLElement;
}

function resolveEditableRoot(el: HTMLElement): HTMLElement {
  if (el instanceof HTMLTextAreaElement || el instanceof HTMLInputElement) return el;
  if (el.getAttribute('contenteditable') === 'true') return el;
  const parent = el.closest('[contenteditable="true"]');
  return parent instanceof HTMLElement ? parent : el;
}

function findFallbackEditable(): HTMLElement | null {
  if (activeEditable && document.contains(activeEditable)) return activeEditable;
  return document.querySelector<HTMLElement>(
    '#prompt-textarea, div.ProseMirror[contenteditable="true"], rich-textarea [contenteditable="true"], textarea'
  );
}

function readInputText(el: HTMLElement | null): string {
  if (!el) return '';
  if (el instanceof HTMLTextAreaElement || el instanceof HTMLInputElement) {
    return el.value;
  }
  return el.innerText || el.textContent || '';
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
    if (!inserted) {
      el.innerText = newText;
      el.dispatchEvent(new InputEvent('input', { bubbles: true, data: newText }));
    }
  } catch {
    el.innerText = newText;
    el.dispatchEvent(new InputEvent('input', { bubbles: true, data: newText }));
  }
}

function findSendButtonNear(editable: HTMLElement | null): HTMLElement | null {
  if (lastSubmitButton && document.contains(lastSubmitButton)) {
    return lastSubmitButton;
  }
  const selectors = [
    'button[data-testid="send-button"]',
    'button[aria-label*="Send" i]',
    'button[type="submit"]',
  ];
  for (const sel of selectors) {
    const btn = document.querySelector<HTMLElement>(sel);
    if (btn && !isZeroLeakUi(btn)) return btn;
  }
  const container = editable?.closest('form, div');
  if (container) {
    const buttons = Array.from(container.querySelectorAll<HTMLElement>('button'));
    const sendBtn = buttons.find((b) => {
      if (isZeroLeakUi(b)) return false;
      const txt = (b.innerText || b.getAttribute('aria-label') || '').toLowerCase();
      return txt.includes('send') || txt.includes('submit') || txt.includes('ask');
    });
    if (sendBtn) return sendBtn;
  }
  return null;
}

function triggerProgrammaticSubmit(editable: HTMLElement | null) {
  bypassNextSend = true;
  window.setTimeout(() => {
    bypassNextSend = false;
  }, 600);

  const btn = findSendButtonNear(editable);
  if (btn) {
    window.setTimeout(() => btn.click(), 40);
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
  maskedText: string,
  leaks: DetectedLeak[],
  newTokenMap: Record<string, string>,
  engineLabel: string
) {
  removeInterceptCard();

  const card = document.createElement('div');
  card.id = 'zeroleak-intercept-card';
  Object.assign(card.style, {
    position: 'fixed',
    bottom: '70px',
    right: '20px',
    width: '375px',
    maxWidth: 'calc(100vw - 32px)',
    zIndex: '2147483647',
    borderRadius: '14px',
    border: '1px solid rgba(245, 158, 11, 0.7)',
    background: 'rgba(2, 6, 23, 0.97)',
    color: '#f8fafc',
    fontFamily: 'system-ui, -apple-system, Segoe UI, sans-serif',
    padding: '14px',
    boxShadow: '0 20px 45px rgba(0, 0, 0, 0.55)',
    backdropFilter: 'blur(12px)',
  });

  const header = document.createElement('div');
  Object.assign(header.style, {
    display: 'flex',
    alignItems: 'center',
    justifyContent: 'space-between',
    marginBottom: '8px',
  });
  header.innerHTML = `
    <div style="display:flex;align-items:center;gap:8px;">
      <span style="display:inline-flex;width:10px;height:10px;border-radius:50%;background:#f59e0b;"></span>
      <strong style="font-size:13px;color:#fef3c7;">ZeroLeak Paused Send</strong>
    </div>
    <span style="font-size:10px;color:#6ee7b7;background:rgba(16,185,129,0.12);padding:2px 7px;border-radius:999px;border:1px solid rgba(16,185,129,0.3);">${escapeHtml(engineLabel)}</span>
  `;

  const chipsWrap = document.createElement('div');
  Object.assign(chipsWrap.style, {
    display: 'flex',
    flexWrap: 'wrap',
    gap: '6px',
    marginBottom: '10px',
  });
  for (const leak of leaks.slice(0, 6)) {
    const chip = document.createElement('span');
    Object.assign(chip.style, {
      fontSize: '11px',
      padding: '3px 8px',
      borderRadius: '999px',
      background: 'rgba(15, 23, 42, 0.9)',
      border: '1px solid rgba(51, 65, 85, 0.9)',
      color: '#cbd5e1',
    });
    chip.innerHTML = `<span style="color:#fda4af;">${escapeHtml(leak.original)}</span> → <code style="color:#6ee7b7;font-family:monospace;">${escapeHtml(leak.placeholder)}</code>`;
    chipsWrap.appendChild(chip);
  }

  const preview = document.createElement('div');
  Object.assign(preview.style, {
    fontSize: '11px',
    fontFamily: 'ui-monospace, SFMono-Regular, Menlo, monospace',
    background: '#0f172a',
    border: '1px solid #1e293b',
    borderRadius: '8px',
    padding: '8px 10px',
    color: '#a7f3d0',
    maxHeight: '90px',
    overflowY: 'auto',
    marginBottom: '10px',
    whiteSpace: 'pre-wrap',
  });
  preview.textContent = maskedText;

  const actions = document.createElement('div');
  Object.assign(actions.style, {
    display: 'flex',
    flexDirection: 'column',
    gap: '6px',
  });

  const maskSendBtn = document.createElement('button');
  maskSendBtn.type = 'button';
  maskSendBtn.textContent = `Mask & Send Now (${maskingStyle === 'context-rich' ? 'Context-Rich' : 'Exact'})`;
  Object.assign(maskSendBtn.style, {
    width: '100%',
    padding: '8px 12px',
    borderRadius: '8px',
    border: 'none',
    background: '#10b981',
    color: '#020617',
    fontSize: '12px',
    fontWeight: '700',
    cursor: 'pointer',
  });
  maskSendBtn.addEventListener('click', () => {
    tokenMap = { ...tokenMap, ...newTokenMap };
    chrome.storage.local.set({ zeroleak_token_map: tokenMap });
    chrome.runtime
      .sendMessage({
        type: 'STATS_DELTA',
        deltas: {
          totalPromptsProtected: 1,
          totalSecretsMasked: leaks.length,
        },
      } satisfies ExtensionMessage)
      .catch(() => {});
    writeInputText(editable, maskedText);
    removeInterceptCard();
    createOrUpdatePill(0, true);
    triggerProgrammaticSubmit(editable);
  });

  const secondaryRow = document.createElement('div');
  Object.assign(secondaryRow.style, {
    display: 'grid',
    gridTemplateColumns: '1fr 1fr',
    gap: '6px',
  });

  const cloudBtn = document.createElement('button');
  cloudBtn.type = 'button';
  cloudBtn.textContent = 'Cloud Check & Rewrite';
  Object.assign(cloudBtn.style, {
    padding: '7px 8px',
    borderRadius: '8px',
    border: '1px solid rgba(56, 189, 248, 0.45)',
    background: 'rgba(14, 165, 233, 0.16)',
    color: '#bae6fd',
    fontSize: '11px',
    fontWeight: '600',
    cursor: 'pointer',
  });
  cloudBtn.addEventListener('click', () => {
    chrome.runtime.sendMessage({
      type: 'PROMPT_CAPTURED',
      payload: {
        text: originalText,
        host: window.location.hostname,
        url: window.location.href,
        updatedAt: Date.now(),
        intercepted: true,
        triggerCloudAudit: true,
      },
    } satisfies ExtensionMessage);
    chrome.runtime.sendMessage({
      type: 'OPEN_SIDEPANEL',
      triggerCloudAudit: true,
    } satisfies ExtensionMessage);
    removeInterceptCard();
  });

  const allowBtn = document.createElement('button');
  allowBtn.type = 'button';
  allowBtn.textContent = 'Send Original';
  Object.assign(allowBtn.style, {
    padding: '7px 8px',
    borderRadius: '8px',
    border: '1px solid #334155',
    background: '#0f172a',
    color: '#94a3b8',
    fontSize: '11px',
    fontWeight: '600',
    cursor: 'pointer',
  });
  allowBtn.addEventListener('click', () => {
    removeInterceptCard();
    triggerProgrammaticSubmit(editable);
  });

  secondaryRow.appendChild(cloudBtn);
  secondaryRow.appendChild(allowBtn);
  actions.appendChild(maskSendBtn);
  actions.appendChild(secondaryRow);

  card.appendChild(header);
  card.appendChild(chipsWrap);
  card.appendChild(preview);
  card.appendChild(actions);
  document.documentElement.appendChild(card);
}

function createOrUpdatePill(quickCount: number, hasText: boolean) {
  let pill = document.getElementById('zeroleak-floating-pill') as HTMLButtonElement | null;
  if (!pill) {
    pill = document.createElement('button');
    pill.id = 'zeroleak-floating-pill';
    pill.type = 'button';
    Object.assign(pill.style, {
      position: 'fixed',
      bottom: '20px',
      right: '20px',
      zIndex: '2147483647',
      display: 'flex',
      alignItems: 'center',
      gap: '8px',
      padding: '8px 14px',
      borderRadius: '9999px',
      border: '1px solid rgba(16, 185, 129, 0.45)',
      background: 'rgba(15, 23, 42, 0.94)',
      color: '#f8fafc',
      fontFamily: 'system-ui, -apple-system, Segoe UI, sans-serif',
      fontSize: '12px',
      fontWeight: '600',
      boxShadow: '0 10px 25px rgba(0, 0, 0, 0.35)',
      cursor: 'pointer',
      backdropFilter: 'blur(8px)',
    });

    pill.addEventListener('click', () => {
      const target = findFallbackEditable();
      if (target) {
        const text = readInputText(target);
        if (text.trim()) {
          chrome.runtime.sendMessage({
            type: 'PROMPT_CAPTURED',
            payload: {
              text,
              host: window.location.hostname,
              url: window.location.href,
              updatedAt: Date.now(),
            },
          } satisfies ExtensionMessage);
        }
      }
      chrome.runtime.sendMessage({ type: 'OPEN_SIDEPANEL' } satisfies ExtensionMessage);
    });

    document.documentElement.appendChild(pill);
  }

  if (quickCount > 0) {
    pill.style.borderColor = 'rgba(245, 158, 11, 0.85)';
    pill.innerHTML = `<span style="display:inline-block;width:8px;height:8px;border-radius:50%;background:#f59e0b;"></span><span>ZeroLeak Guard: ${quickCount} alert${quickCount > 1 ? 's' : ''}</span>`;
  } else if (hasText) {
    pill.style.borderColor = 'rgba(16, 185, 129, 0.6)';
    pill.innerHTML = `<span style="display:inline-block;width:8px;height:8px;border-radius:50%;background:#10b981;"></span><span>ZeroLeak Armed</span>`;
  } else {
    pill.style.borderColor = 'rgba(148, 163, 184, 0.35)';
    pill.innerHTML = `<span style="display:inline-block;width:8px;height:8px;border-radius:50%;background:#10b981;"></span><span>ZeroLeak Active</span>`;
  }
}

function showRestoreToast(count: number) {
  let toast = document.getElementById('zeroleak-toast');
  if (!toast) {
    toast = document.createElement('div');
    toast.id = 'zeroleak-toast';
    Object.assign(toast.style, {
      position: 'fixed',
      bottom: '64px',
      right: '20px',
      zIndex: '2147483647',
      padding: '8px 12px',
      borderRadius: '10px',
      background: 'rgba(6, 78, 59, 0.95)',
      border: '1px solid rgba(52, 211, 153, 0.6)',
      color: '#ecfdf5',
      fontFamily: 'system-ui, -apple-system, Segoe UI, sans-serif',
      fontSize: '12px',
      fontWeight: '600',
      boxShadow: '0 8px 20px rgba(0, 0, 0, 0.3)',
      transition: 'opacity 0.25s ease',
    });
    document.documentElement.appendChild(toast);
  }
  toast.textContent = `🔓 ZeroLeak restored ${count} secret${count > 1 ? 's' : ''} locally`;
  toast.style.opacity = '1';
  window.setTimeout(() => {
    if (toast) toast.style.opacity = '0';
  }, 3200);
}

function tryInterceptPromptSubmission(e: Event, editable: HTMLElement | null): boolean {
  if (bypassNextSend || !editable) return false;
  const text = readInputText(editable).trim();
  if (!text) return false;

  // Prefer the richer Gemini Nano scan if the Side Panel already scanned this exact draft
  if (
    latestScanCache &&
    latestScanCache.originalPrompt.trim() === text &&
    latestScanCache.leaks.length > 0
  ) {
    e.preventDefault();
    e.stopImmediatePropagation();
    showInterceptCard(
      editable,
      text,
      latestScanCache.maskedPrompt,
      latestScanCache.leaks,
      latestScanCache.tokenMap,
      latestScanCache.engine.modelLabel
    );
    return true;
  }

  const candidates = runLocalRegexAndWatchlist(text, customRules);
  if (candidates.length === 0) return false;

  const { maskedPrompt, leaks, tokenMap: newMap } = buildMaskedPrompt(
    text,
    candidates,
    tokenMap,
    maskingStyle
  );
  if (leaks.length === 0 || maskedPrompt === text) return false;

  e.preventDefault();
  e.stopImmediatePropagation();

  chrome.runtime.sendMessage({
    type: 'PROMPT_CAPTURED',
    payload: {
      text,
      host: window.location.hostname,
      url: window.location.href,
      updatedAt: Date.now(),
      intercepted: true,
    },
  } satisfies ExtensionMessage);

  showInterceptCard(
    editable,
    text,
    maskedPrompt,
    leaks,
    newMap,
    'Local Guard (0ms)'
  );
  return true;
}

document.addEventListener(
  'keydown',
  (e) => {
    if (e.key !== 'Enter' || e.shiftKey || e.ctrlKey || e.metaKey || e.altKey) return;
    if (!isEligibleInput(e.target)) return;
    const editable = resolveEditableRoot(e.target);
    activeEditable = editable;
    tryInterceptPromptSubmission(e, editable);
  },
  true
);

document.addEventListener(
  'click',
  (e) => {
    if (isZeroLeakUi(e.target)) return;
    const target = e.target instanceof HTMLElement ? e.target : null;
    const btn = target?.closest('button');
    if (!btn) return;

    const label = `${btn.innerText || ''} ${btn.getAttribute('aria-label') || ''} ${btn.getAttribute('data-testid') || ''} ${btn.type || ''}`.toLowerCase();
    const looksLikeSend =
      label.includes('send') || label.includes('submit') || btn.type === 'submit';
    if (!looksLikeSend) return;

    const editable = findFallbackEditable();
    if (!editable) return;
    lastSubmitButton = btn;
    tryInterceptPromptSubmission(e, editable);
  },
  true
);

function handleInputActivity(target: EventTarget | null) {
  if (!isEligibleInput(target)) return;
  activeEditable = resolveEditableRoot(target);
  const text = readInputText(activeEditable);
  const quickHits = text.trim() ? runLocalRegexAndWatchlist(text, customRules) : [];
  createOrUpdatePill(quickHits.length, text.trim().length > 0);

  window.clearTimeout(scanDebounce);
  scanDebounce = window.setTimeout(() => {
    if (!activeEditable) return;
    const latestText = readInputText(activeEditable);
    if (!latestText.trim()) return;
    chrome.runtime.sendMessage({
      type: 'PROMPT_CAPTURED',
      payload: {
        text: latestText,
        host: window.location.hostname,
        url: window.location.href,
        updatedAt: Date.now(),
      },
    } satisfies ExtensionMessage);
  }, 450);
}

document.addEventListener('focusin', (e) => handleInputActivity(e.target), true);
document.addEventListener('input', (e) => handleInputActivity(e.target), true);
document.addEventListener(
  'paste',
  (e) => {
    window.setTimeout(() => handleInputActivity(e.target), 50);
  },
  true
);

function isInsideEditableOrUi(node: Node): boolean {
  const el = node instanceof HTMLElement ? node : node.parentElement;
  if (!el) return true;
  if (isZeroLeakUi(el)) return true;
  if (
    el.closest(
      'textarea, input, [contenteditable="true"], [data-zeroleak-keep-masked="true"]'
    )
  ) {
    return true;
  }
  return false;
}

function runRestorePass() {
  if (isRestoringDom) return;
  if (Object.keys(tokenMap).length === 0 || !document.body) return;

  isRestoringDom = true;
  let totalRestored = 0;
  const restoredItemsMap = new Map<string, { placeholder: string; original: string; restoredAt: number }>();

  try {
    const walker = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
    const nodesToUpdate: Array<{ node: Text; newValue: string }> = [];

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

    for (const item of nodesToUpdate) {
      item.node.nodeValue = item.newValue;
    }

    if (totalRestored > 0) {
      showRestoreToast(totalRestored);
      chrome.runtime
        .sendMessage({
          type: 'RESPONSE_RESTORED',
          count: totalRestored,
          items: Array.from(restoredItemsMap.values()),
        } satisfies ExtensionMessage)
        .catch(() => {});
    }
  } finally {
    isRestoringDom = false;
  }
}

function scheduleRestorePass() {
  window.clearTimeout(restoreDebounce);
  restoreDebounce = window.setTimeout(runRestorePass, 550);
}

const domObserver = new MutationObserver(() => {
  if (isRestoringDom || Object.keys(tokenMap).length === 0) return;
  scheduleRestorePass();
});

if (document.body) {
  domObserver.observe(document.body, {
    childList: true,
    subtree: true,
    characterData: true,
  });
}

chrome.runtime.onMessage.addListener((message: ExtensionMessage, _sender, sendResponse) => {
  if (message.type === 'APPLY_MASKED_PROMPT') {
    tokenMap = { ...tokenMap, ...message.tokenMap };
    chrome.storage.local.set({ zeroleak_token_map: tokenMap });

    const target = findFallbackEditable();
    if (target) {
      writeInputText(target, message.maskedText);
      removeInterceptCard();
      createOrUpdatePill(0, true);
      if (message.autoSubmit) {
        triggerProgrammaticSubmit(target);
      }
      sendResponse({ ok: true });
    } else {
      sendResponse({ ok: false, error: 'No active chatbox found on this page.' });
    }
    return false;
  }

  if (message.type === 'REQUEST_SCAN_ACTIVE_INPUT') {
    const target = findFallbackEditable();
    const text = readInputText(target);
    sendResponse({
      text,
      host: window.location.hostname,
      url: window.location.href,
    });
    return false;
  }

  return false;
});
