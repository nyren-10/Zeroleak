import type { ActiveDraftPayload, ExtensionMessage } from '../shared/types';

// Allow opening the Side Panel directly when the user clicks the extension toolbar icon
chrome.sidePanel
  .setPanelBehavior({ openPanelOnActionClick: true })
  .catch((err) => console.warn('[ZeroLeak] setPanelBehavior error:', err));

let latestDraft: ActiveDraftPayload | null = null;

chrome.runtime.onMessage.addListener(
  (message: ExtensionMessage, sender, sendResponse) => {
    if (message.type === 'OPEN_SIDEPANEL') {
      const tabId = sender.tab?.id;
      const windowId = sender.tab?.windowId;
      if (message.triggerCloudAudit && latestDraft) {
        latestDraft = { ...latestDraft, triggerCloudAudit: true };
        chrome.storage.local.set({ zeroleak_latest_draft: latestDraft });
      }
      if (tabId !== undefined) {
        chrome.sidePanel
          .open({ tabId })
          .then(() => {
            if (message.triggerCloudAudit) {
              setTimeout(() => {
                chrome.runtime.sendMessage(message).catch(() => {});
              }, 250);
            }
            sendResponse({ ok: true });
          })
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

    if (message.type === 'PROMPT_CAPTURED') {
      latestDraft = message.payload;
      chrome.storage.local.set({ zeroleak_latest_draft: message.payload });
      chrome.runtime.sendMessage(message).catch(() => {});
      sendResponse({ ok: true });
      return false;
    }

    if (message.type === 'GET_ACTIVE_DRAFT') {
      if (latestDraft) {
        sendResponse({ draft: latestDraft });
        return false;
      }
      chrome.storage.local.get(['zeroleak_latest_draft']).then((res) => {
        sendResponse({ draft: res.zeroleak_latest_draft ?? null });
      });
      return true;
    }

    if (message.type === 'SYNC_TOKEN_MAP') {
      chrome.storage.local.get(['zeroleak_token_map']).then((res) => {
        const merged = { ...(res.zeroleak_token_map || {}), ...message.tokenMap };
        chrome.storage.local.set({ zeroleak_token_map: merged }).then(() => {
          sendResponse({ ok: true, tokenMap: merged });
        });
      });
      return true;
    }

    if (message.type === 'STATS_DELTA' || message.type === 'RESPONSE_RESTORED') {
      chrome.storage.local.get(['zeroleak_stats']).then((res) => {
        const prev = res.zeroleak_stats || {
          totalPromptsProtected: 0,
          totalSecretsMasked: 0,
          onDeviceScans: 0,
          cloudAudits: 0,
          responsesRestored: 0,
        };
        const deltas =
          message.type === 'RESPONSE_RESTORED'
            ? { responsesRestored: message.count }
            : message.deltas;
        const updated = {
          totalPromptsProtected:
            prev.totalPromptsProtected + (deltas.totalPromptsProtected || 0),
          totalSecretsMasked:
            prev.totalSecretsMasked + (deltas.totalSecretsMasked || 0),
          onDeviceScans: prev.onDeviceScans + (deltas.onDeviceScans || 0),
          cloudAudits: prev.cloudAudits + (deltas.cloudAudits || 0),
          responsesRestored: prev.responsesRestored + (deltas.responsesRestored || 0),
        };
        chrome.storage.local.set({ zeroleak_stats: updated });
      });
      chrome.runtime.sendMessage(message).catch(() => {});
      sendResponse({ ok: true });
      return false;
    }

    return false;
  }
);
