import {
  DEFAULT_POLICY,
  runCloudMosaicAudit,
  scanPromptLocally,
} from '../ai/hybridEngine';
import { fetchRemotePolicy } from '../firebase/services';
import type { ExtensionMessage, RemotePolicyConfig } from '../shared/types';

let cachedPolicy: RemotePolicyConfig = DEFAULT_POLICY;
fetchRemotePolicy()
  .then((p) => {
    cachedPolicy = p;
  })
  .catch(() => {});

chrome.runtime.onMessage.addListener(
  (message: ExtensionMessage | { type: 'OFFSCREEN_PING' }, _sender, sendResponse) => {
    if (message.type === 'OFFSCREEN_PING') {
      sendResponse({ ok: true });
      return false;
    }

    if (message.type === 'OFFSCREEN_STEP1_HYBRID') {
      scanPromptLocally(
        message.text,
        message.customRules,
        cachedPolicy,
        message.strictLocal || !navigator.onLine,
        message.existingTokenMap,
        message.maskingStyle,
        message.priority || 'submit',
        async () => navigator.onLine && await chrome.runtime.sendMessage({ type: 'CAN_USE_CLOUD' }) === true
      )
        .then((result) => sendResponse({ ok: true, result }))
        .catch((err) =>
          sendResponse({
            ok: false,
            error: err instanceof Error ? err.message : 'Step 1 scan error',
          })
        );
      return true;
    }

    if (message.type === 'OFFSCREEN_STEP2_CLOUD_AUDIT') {
      runCloudMosaicAudit(message.maskedPrompt, message.tokenMap, cachedPolicy)
        .then((audit) => sendResponse({ ok: true, audit }))
        .catch((err) =>
          sendResponse({
            ok: false,
            error: err instanceof Error ? err.message : 'Cloud audit error',
          })
        );
      return true;
    }

    return false;
  }
);
