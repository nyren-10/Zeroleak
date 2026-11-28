# 🛡️ ZeroLeak — Hybrid AI Privacy Firewall

> **#BuildHybridAI 2026 Submission** • Built with **Firebase AI Logic** (`InferenceMode.PREFER_ON_DEVICE`), **Gemini Nano**, **App Check**, **Auth**, **Firestore**, **Remote Config**, and **Firebase Hosting**.

ZeroLeak is a two-layer Chrome Extension privacy firewall that stops confidential details from leaking into external AI chats (ChatGPT, Claude, Gemini) and web forms:

1. **Step 1 — Flag & Mask Locally (On-Device AI + Local Rules):**  
   Scans your prompt **inside Chrome** using Firebase AI Logic (`InferenceMode.PREFER_ON_DEVICE`) + a deterministic 0ms local regex/watchlist guard. Replaces sensitive names, amounts, orgs, emails, and API keys with reversible tokens (`[PERSON_1]`, `[AMOUNT_1]`, `[ORG_1]`). Your secret map stays strictly in local browser storage.
2. **Step 2 — Consent Gate + Cloud Mosaic Audit (Firebase AI Logic Cloud):**  
   Informs you what was flagged and asks your explicit permission before contacting the cloud. If allowed, **only the masked placeholders** are sent to Cloud Gemini to detect indirect re-identification clues and rewrite the prompt cleanly while keeping every `[TOKEN]` intact.
3. **Step 3 — Auto-Restore Original Words Locally:**  
   When the external LLM responds using `[PERSON_1]`, `[AMOUNT_1]`, `[ORG_1]`, ZeroLeak automatically swaps the placeholders back to your original words right on your screen.

---

## 📁 Project Structure (Clean Split for 2 Laptops)

- `public/manifest.json` — Chrome Extension Manifest V3 definition
- `src/shared/` — Shared TypeScript types (`types.ts`) & masking/restoration engine (`masking.ts`)
- `src/content/` — Webpage interceptor, floating shield pill, & Step 3 auto-unmasker
- `src/ai/` — `localRegex.ts` + `hybridEngine.ts` (Firebase AI Logic `PREFER_ON_DEVICE` & `ONLY_IN_CLOUD`)
- `src/firebase/` — Firebase App, App Check, AI Logic, Auth, Firestore, & Remote Config setup
- `src/sidepanel/` — Chrome Side Panel React UI (Steps 1–3, Watchlist, Stats, Firebase panel)
- `hosting/` — Interactive web test sandbox & landing page for Firebase Hosting

---

## 🚀 Quick Start (Run the Extension Locally)

### 1. Install & Build
```bash
npm install
npm run build
```
This outputs the ready-to-load Chrome Extension inside `dist/`.

### 2. Load into Google Chrome
1. Open `chrome://extensions`
2. Turn **ON** **Developer mode** (top-right)
3. Click **Load unpacked** and select the `dist/` folder inside this repo
4. Click the **ZeroLeak** icon in your Chrome toolbar (or the floating `ZeroLeak` pill on any textbox) to open the Side Panel!

### 3. Enable On-Device Gemini Nano in Chrome (Optional — Auto-Falls Back to Cloud If Off)
- Requires **Chrome Desktop 139+**
- Visit `chrome://flags/#prompt-api-for-gemini-nano` and `chrome://flags/#optimization-guide-on-device-model` (BypassPerfRequirement) → **Enabled** → Relaunch Chrome
- Inside ZeroLeak's **Firebase** tab, click **Initialize / Download On-Device Gemini Nano**

---

## 🔥 Firebase Setup

1. Log into Firebase CLI:
   ```bash
   npx -y firebase-tools@latest login
   ```
2. Create or select a Firebase project, register a Web App, and enable AI Logic:
   ```bash
   npx -y firebase-tools@latest init ailogic
   ```
3. Copy `.env.example` to `.env.local` and paste your Firebase web config keys.
4. In **Firebase Console**:
   - **Authentication:** Enable *Email/Password* and *Anonymous* sign-in
   - **Cloud Firestore:** Create a database (`users/{uid}` stores only custom watchlist keywords & anonymized counters — never raw prompts)
   - **App Check:** Register your local debug token printed in the extension Side Panel console (`Security > App Check > Apps > Manage debug tokens`)
   - **Remote Config (optional):** Add `zeroleak_cloud_model`, `zeroleak_fallback_model`, `zeroleak_sensitivity`, `zeroleak_enable_mosaic_audit`
5. Rebuild (`npm run build`) and reload the extension in `chrome://extensions`.

### Deploy the Live Test Sandbox (Firebase Hosting)
```bash
npm run build:hosting
npx -y firebase-tools@latest deploy --only hosting
```

---

## 📄 License
Licensed under the [Apache License 2.0](LICENSE).
