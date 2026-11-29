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
    if (
      res.zeroleak_masking_style === 'exact' ||
      res.zeroleak_masking_style === 'context-rich'
    ) {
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

function triggerProgrammaticSubmit(editable: HTMLElement | null) {
  // Give React/ProseMirror/Angular 100ms to flush the masked input state before clicking Send
  window.setTimeout(() => {
    bypassNextSend = true;
    try {
      const btn = findSendButtonNear(editable);
      if (btn) {
        btn.click();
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
      window.setTimeout(() => {
        bypassNextSend = false;
      }, 150);
    }
  }, 100);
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
  latencyMs: number
) {
  removeInterceptCard();

  let currentStyle: MaskingStyle = maskingStyle;
  const buildForStyle = (style: MaskingStyle) =>
    buildMaskedPrompt(
      originalText,
      initialLeaks.map((l) => ({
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
  Object.assign(card.style, {
    position: 'fixed',
    bottom: '70px',
    right: '20px',
    width: '390px',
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
    gap: '8px',
  });
  header.innerHTML = `
    <div style="display:flex;align-items:center;gap:8px;">
      <span style="display:inline-flex;width:10px;height:10px;border-radius:50%;background:#f59e0b;"></span>
      <strong style="font-size:13px;color:#fef3c7;">${built.leaks.length} Secret${built.leaks.length > 1 ? 's' : ''} Flagged</strong>
    </div>
    <span style="font-size:10px;color:#6ee7b7;background:rgba(16,185,129,0.12);padding:2px 7px;border-radius:999px;border:1px solid rgba(16,185,129,0.3);">${escapeHtml(engineLabel)}</span>
  `;

  const chipsWrap = document.createElement('div');
  Object.assign(chipsWrap.style, {
    display: 'flex',
    flexWrap: 'wrap',
    gap: '5px',
    marginBottom: '9px',
  });

  const modeToggleRow = document.createElement('div');
  Object.assign(modeToggleRow.style, {
    display: 'flex',
    alignItems: 'center',
    justifyContent: 'space-between',
    marginBottom: '6px',
    fontSize: '11px',
    color: '#94a3b8',
  });

  const styleLabel = document.createElement('span');
  const styleBtn = document.createElement('button');
  styleBtn.type = 'button';
  Object.assign(styleBtn.style, {
    background: '#0f172a',
    border: '1px solid #334155',
    borderRadius: '6px',
    color: '#a7f3d0',
    fontSize: '10px',
    padding: '2px 8px',
    cursor: 'pointer',
  });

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

  const cloudResultBox = document.createElement('div');
  Object.assign(cloudResultBox.style, {
    display: 'none',
    marginBottom: '10px',
    padding: '9px 10px',
    borderRadius: '8px',
    border: '1px solid rgba(56, 189, 248, 0.4)',
    background: 'rgba(12, 74, 110, 0.25)',
    fontSize: '11px',
  });

  const renderMaskState = () => {
    chipsWrap.innerHTML = '';
    for (const leak of built.leaks.slice(0, 6)) {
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
    styleLabel.textContent =
      currentStyle === 'context-rich'
        ? 'Masked preview (keeps safe context):'
        : 'Masked preview (exact tokens):';
    styleBtn.textContent =
      currentStyle === 'context-rich' ? 'Switch to Exact' : 'Switch to Context-Rich';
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
  Object.assign(actions.style, {
    display: 'flex',
    flexDirection: 'column',
    gap: '6px',
  });

  let activePromptToSend = () => built.maskedPrompt;

  const maskSendBtn = document.createElement('button');
  maskSendBtn.type = 'button';
  maskSendBtn.textContent = 'Mask & Send';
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

  const completeMaskAndSend = () => {
    const finalText = activePromptToSend();
    tokenMap = { ...tokenMap, ...built.tokenMap };
    chrome.storage.local.set({ zeroleak_token_map: tokenMap });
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
          engineMode,
          modelLabel: engineLabel,
          secretsCount: built.leaks.length,
          latencyMs,
          tokensPreview: built.leaks.map((l) => l.placeholder),
          details: `Masked ${built.leaks.length} secret(s) (${currentStyle}) before sending`,
        },
      } satisfies ExtensionMessage)
      .catch(() => {});

    writeInputText(editable, finalText);
    removeInterceptCard();
    createOrUpdatePill(0, true);
    triggerProgrammaticSubmit(editable);
  };

  maskSendBtn.addEventListener('click', completeMaskAndSend);

  const secondaryRow = document.createElement('div');
  Object.assign(secondaryRow.style, {
    display: 'grid',
    gridTemplateColumns: '1fr auto',
    gap: '6px',
  });

  const cloudBtn = document.createElement('button');
  cloudBtn.type = 'button';
  cloudBtn.textContent = 'Cloud Check & Rewrite';
  Object.assign(cloudBtn.style, {
    padding: '7px 10px',
    borderRadius: '8px',
    border: '1px solid rgba(56, 189, 248, 0.45)',
    background: 'rgba(14, 165, 233, 0.16)',
    color: '#bae6fd',
    fontSize: '11px',
    fontWeight: '600',
    cursor: 'pointer',
  });

  cloudBtn.addEventListener('click', () => {
    cloudBtn.disabled = true;
    cloudBtn.textContent = 'Auditing masked draft in Cloud...';
    chrome.runtime.sendMessage(
      {
        type: 'RUN_STEP2_CLOUD_AUDIT',
        maskedPrompt: built.maskedPrompt,
        tokenMap: built.tokenMap,
        host: window.location.hostname,
      } satisfies ExtensionMessage,
      (resp: { ok: boolean; audit?: CloudAuditResult; error?: string } | undefined) => {
        cloudBtn.disabled = false;
        if (!resp?.ok || !resp.audit) {
          cloudBtn.textContent = 'Cloud Check Unavailable (Send Local)';
          cloudResultBox.style.display = 'block';
          cloudResultBox.innerHTML = `<span style="color:#fda4af;">${escapeHtml(resp?.error || 'Offline or cloud unavailable — you can still Mask & Send locally!')}</span>`;
          return;
        }
        const audit = resp.audit;
        activePromptToSend = () => audit.rewrittenMaskedPrompt;
        preview.textContent = audit.rewrittenMaskedPrompt;
        maskSendBtn.textContent = 'Send Cloud-Rewritten Prompt';
        maskSendBtn.style.background = '#38bdf8';
        cloudBtn.style.display = 'none';

        const warningsHtml =
          audit.reidentificationWarnings.length > 0
            ? `<div style="margin-top:4px;color:#fde68a;">• ${audit.reidentificationWarnings.map(escapeHtml).join('<br/>• ')}</div>`
            : '';
        cloudResultBox.style.display = 'block';
        cloudResultBox.innerHTML = `
          <div style="display:flex;justify-content:space-between;align-items:center;">
            <strong style="color:#7dd3fc;">☁️ Cloud Audit (${escapeHtml(audit.modelUsed)})</strong>
            <span style="text-transform:uppercase;font-weight:700;color:#6ee7b7;">Risk: ${escapeHtml(audit.riskLevel)} (${audit.latencyMs}ms)</span>
          </div>
          ${warningsHtml}
        `;
      }
    );
  });

  const allowBtn = document.createElement('button');
  allowBtn.type = 'button';
  allowBtn.textContent = 'Send Original';
  Object.assign(allowBtn.style, {
    padding: '7px 10px',
    borderRadius: '8px',
    border: '1px solid #334155',
    background: '#0f172a',
    color: '#94a3b8',
    fontSize: '11px',
    fontWeight: '600',
    cursor: 'pointer',
  });
  allowBtn.addEventListener('click', () => {
    chrome.runtime
      .sendMessage({
        type: 'APPEND_AUDIT_LOG',
        entry: {
          host: window.location.hostname,
          step: 'bypassed',
          engineMode,
          modelLabel: 'User Override',
          secretsCount: built.leaks.length,
          details: 'User chose Send Original anyway',
        },
      } satisfies ExtensionMessage)
      .catch(() => {});
    removeInterceptCard();
    triggerProgrammaticSubmit(editable);
  });

  secondaryRow.appendChild(cloudBtn);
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
      chrome.runtime.sendMessage({ type: 'OPEN_SIDEPANEL' } satisfies ExtensionMessage);
    });

    document.documentElement.appendChild(pill);
  }

  if (quickCount > 0) {
    pill.style.borderColor = 'rgba(245, 158, 11, 0.85)';
    pill.innerHTML = `<span style="display:inline-block;width:8px;height:8px;border-radius:50%;background:#f59e0b;"></span><span>ZeroLeak: ${quickCount} alert${quickCount > 1 ? 's' : ''} • Logs</span>`;
  } else if (hasText) {
    pill.style.borderColor = 'rgba(16, 185, 129, 0.6)';
    pill.innerHTML = `<span style="display:inline-block;width:8px;height:8px;border-radius:50%;background:#10b981;"></span><span>ZeroLeak Guard On • Logs</span>`;
  } else {
    pill.style.borderColor = 'rgba(148, 163, 184, 0.35)';
    pill.innerHTML = `<span style="display:inline-block;width:8px;height:8px;border-radius:50%;background:#10b981;"></span><span>ZeroLeak Logs</span>`;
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
      latestScanCache.leaks,
      latestScanCache.engine.modelLabel,
      latestScanCache.engine.mode,
      latestScanCache.engine.latencyMs
    );
    return true;
  }

  const start = performance.now();
  const candidates = runLocalRegexAndWatchlist(text, customRules);
  if (candidates.length === 0) return false;

  const { maskedPrompt, leaks } = buildMaskedPrompt(
    text,
    candidates,
    tokenMap,
    maskingStyle
  );
  if (leaks.length === 0 || maskedPrompt === text) return false;

  e.preventDefault();
  e.stopImmediatePropagation();
  const ms = Math.max(1, Math.round(performance.now() - start));

  // Trigger a fresh background Hybrid AI scan asynchronously if needed, and show instant card immediately
  showInterceptCard(
    editable,
    text,
    leaks,
    'Offline Regex & Watchlist Guard',
    'local-regex-only',
    ms
  );
  return true;
}

function isButtonNearEditable(btn: HTMLElement, editable: HTMLElement): boolean {
  let parent: HTMLElement | null = editable;
  for (let i = 0; i < 6 && parent; i++) {
    if (parent.contains(btn)) return true;
    parent = parent.parentElement;
  }
  return false;
}

function findEditableNearButton(btn: HTMLElement): HTMLElement | null {
  let parent: HTMLElement | null = btn.parentElement;
  for (let i = 0; i < 7 && parent; i++) {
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

function isLikelySendButton(btn: HTMLElement, editable: HTMLElement): boolean {
  // Never intercept buttons inside modals, dialogs, dropdown menus, nav bars, or headers
  if (
    btn.closest(
      '[role="dialog"], [role="alertdialog"], [aria-modal="true"], [role="menu"], nav, aside, header'
    )
  ) {
    return false;
  }

  // Must belong to the same composer/form wrapper as the active prompt box
  if (!isButtonNearEditable(btn, editable)) {
    return false;
  }

  const attrs = `${btn.innerText || ''} ${btn.getAttribute('aria-label') || ''} ${btn.getAttribute('data-testid') || ''} ${btn.getAttribute('title') || ''} ${btn.className || ''} ${(btn as HTMLButtonElement).type || ''}`.toLowerCase();
  if (
    attrs.includes('mic') ||
    attrs.includes('voice') ||
    attrs.includes('attach') ||
    attrs.includes('upload') ||
    attrs.includes('file') ||
    attrs.includes('plus') ||
    attrs.includes('tool') ||
    attrs.includes('model') ||
    attrs.includes('stop') ||
    attrs.includes('cancel') ||
    attrs.includes('delete') ||
    attrs.includes('remove') ||
    attrs.includes('close') ||
    attrs.includes('copy') ||
    attrs.includes('edit') ||
    attrs.includes('share')
  ) {
    return false;
  }
  if (
    attrs.includes('send') ||
    attrs.includes('submit') ||
    btn.getAttribute('type') === 'submit' ||
    btn.id === 'composer-submit-button'
  ) {
    return true;
  }
  // Icon-only button in same composer wrapper on the right/bottom side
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

window.addEventListener(
  'keydown',
  (e) => {
    if (e.key !== 'Enter' || e.shiftKey || e.ctrlKey || e.metaKey || e.altKey) return;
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

function handlePointerOrClickSend(e: Event) {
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

function processEditableActivity(editable: HTMLElement | null) {
  if (!editable) return;
  activeEditable = editable;
  const text = readInputText(activeEditable);
  const quickHits = text.trim() ? runLocalRegexAndWatchlist(text, customRules) : [];
  createOrUpdatePill(quickHits.length, text.trim().length > 0);

  window.clearTimeout(scanDebounce);
  scanDebounce = window.setTimeout(() => {
    if (!activeEditable) return;
    const latestText = readInputText(activeEditable).trim();
    if (!latestText || latestText.length < 12) return;

    chrome.runtime
      .sendMessage({
        type: 'RUN_STEP1_HYBRID',
        text: latestText,
        host: window.location.hostname,
        maskingStyle,
        existingTokenMap: tokenMap,
      } satisfies ExtensionMessage)
      .catch(() => {});
  }, 350);
}

function handleInputActivity(e: Event) {
  processEditableActivity(findEditableFromEvent(e));
}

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
