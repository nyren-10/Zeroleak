# ZeroLeak — Hybrid AI Privacy Firewall

**ZeroLeak** is a Manifest V3 Chrome Extension and web sandbox that protects sensitive personal, financial, medical, and corporate data before it leaves your browser for external AI chats (**ChatGPT**, **Google Gemini**, **Google AI Studio**, **Claude**, **Perplexity**, **Microsoft Copilot**, **DeepSeek**, **Grok**, and more).

Built with **Firebase AI Logic** (`InferenceMode.PREFER_ON_DEVICE` & `ONLY_IN_CLOUD`), **Gemini Nano**, **App Check**, **Anonymous Auth**, **Cloud Firestore**, **Remote Config**, and **Firebase Hosting**.

- **Live Web Sandbox:** https://zeroleak-hybrid-26.web.app
- **Source Repository:** https://github.com/nyren-10/Zeroleak

---

## How ZeroLeak Works (3-Step Hybrid Architecture)

```text
Prompt in Browser ─► [1. Local Guard + Gemini Nano (On-Device)] ─► [2. Intercept & Consent Card]
                                                                            │
        ┌───────────────────────────────────────────────────────────────────┘
        ▼
  (Optional) Check Masked Draft in Cloud ─► Sends ONLY [TOKENS] to Gemini Cloud Audit
        │
        ▼
  Send Masked Draft ─► External LLM Replies with [TOKENS] ─► [3. Auto-Restore Locally in DOM]
```

1. **Step 1 — Flag & Mask Locally (`PREFER_ON_DEVICE`)**
   - Combines a deterministic **0ms local structural & watchlist guard** (API keys, database URIs, private IPs, PAN, Aadhaar, SSN, IFSC, UPI handles, emails, phones, salaries/currencies, clinical dosages/PHI) with **on-device Gemini Nano** semantic extraction via Firebase AI Logic.
   - Replaces sensitive values locally with reversible placeholders (`[PERSON_1]`, `[ORG_1]`, `[AMOUNT_1]`, `[SECRET_1]`, `[LOCATION_1]`).
   - Supports two masking styles toggled live in the review card:
     - **Context-rich (`Draft with context`):** e.g. `[AMOUNT_1 (~few thousand INR)]` so external LLMs still understand scale and domain context without seeing real figures.
     - **Exact tokens (`Draft with exact tokens`):** strict placeholders (`[AMOUNT_1]`).
   - Your original-to-token vault stays strictly in local browser storage (`chrome.storage.local`).

2. **Step 2 — Consent Gate & Opt-In Cloud Mosaic Audit (`ONLY_IN_CLOUD`)**
   - Pauses prompt submission across `Enter`, `Send` button clicks, and form submits so you explicitly review flagged items before sending.
   - Never silently auto-sends unmasked text if an AI scan times out or errors.
   - Clicking **Check masked draft in cloud** sends **only the masked draft** (never raw words) to **Gemini (`gemini-3.5-flash-lite`)** via Firebase AI Logic to catch indirect re-identification clues ("mosaic risk") and refine the prompt while preserving every placeholder token.

3. **Step 3 — Local Auto-Restoration**
   - Observes streamed assistant responses in the DOM and automatically swaps `[PERSON_1]`, `[ORG_1]`, `[AMOUNT_1]`, etc. back into the original text locally — displaying a brief confirmation toast (`Restored N secret(s) locally`).

---

## Key Features

- **Dedicated AI Chat Interception:** Scoped cleanly to supported AI chat platforms (`chatgpt.com`, `gemini.google.com`, `aistudio.google.com`, `notebooklm.google.com`, `claude.ai`, `perplexity.ai`, `copilot.microsoft.com`, `chat.deepseek.com`, `grok.com`, `poe.com`, `chat.mistral.ai`, `huggingface.co/chat`) and the ZeroLeak web sandbox — never interferes with regular forms or non-AI sites.
- **Resilient Hybrid AI Cascade:** Runs structured on-device Gemini Nano first, retries unconstrained Nano if Chrome's grammar engine stalls, and seamlessly uses Firebase AI Logic Cloud Fallback when on-device inference is unavailable.
- **Side Panel Privacy Report (`sidepanel.html`):**
  - Live **Activity** feed showing detection engine (`On device`, `Cloud fallback`, `Cloud check`, `Local rules`, `Browser`) and scan latency.
  - Cumulative **Prompts protected**, **Secrets masked**, **Scans**, **Cloud checks**, and **Replies restored** counters.
  - **Scanner** status with one-click **Download Gemini Nano** warm-up and **Clear vault** control.
  - **Watchlist** for custom keywords/project codenames synced privately per anonymous user via Firestore.
- **Strict Privacy Data Model:** `firestore.rules` permits only user-owned `watchlist` terms and anonymized integer counters under `users/{uid}` — raw prompts, masked drafts, and token maps are never uploaded to Firestore.

---

## Tech Stack

| Layer | Technology |
| :--- | :--- |
| Extension Platform | Chrome Extension Manifest V3 (`sidePanel`, `offscreen`, `storage`, `activeTab`) |
| Hybrid AI Inference | Firebase AI Logic (`firebase/ai`), Chrome Prompt API (**Gemini Nano**), `gemini-3.5-flash-lite` |
| Firebase Services | App Check (`ReCaptchaV3Provider`), Anonymous Auth, Cloud Firestore, Remote Config, Hosting |
| Frontend & Tooling | React 19, TypeScript, Vite 6, Tailwind CSS v4, Lucide Icons |

---

## Project Structure

```text
├── public/
│   ├── manifest.json          # MV3 manifest (service worker, side panel, content script)
│   ├── review.css             # Intercept card, floating shield pill, and restore toast styles
│   └── icons/                 # Extension icons (16/48/128)
├── src/
│   ├── ai/
│   │   ├── hybridEngine.ts    # Step 1 (PREFER_ON_DEVICE + fallback) & Step 2 (ONLY_IN_CLOUD)
│   │   └── localRegex.ts      # 0ms structural detectors, clinical/financial rules & watchlist
│   ├── background/index.ts    # MV3 service worker, offscreen lifecycle, audit logs & stats
│   ├── content/index.ts       # Prompt interceptor, review UI, and DOM auto-restorer
│   ├── firebase/
│   │   ├── config.ts          # Firebase app, App Check, AI Logic, Auth, Firestore, Remote Config
│   │   └── services.ts        # Auth, Remote Config fetch, Firestore watchlist & stat counters
│   ├── offscreen/main.ts      # Offscreen host running Firebase AI Logic outside tab CSPs
│   ├── shared/
│   │   ├── masking.ts         # Fuzzy substring resolver, token vaulting, and Step 3 restorer
│   │   └── types.ts           # Shared TypeScript interfaces and runtime message contracts
│   └── sidepanel/App.tsx      # Side Panel Privacy Report UI
├── hosting/                   # Standalone interactive web sandbox deployed to Firebase Hosting
├── firestore.rules            # Strict user-scoped Firestore security rules
├── remote_config.json         # Default Remote Config model and sensitivity parameters
├── vite.config.ts             # Side panel, offscreen, and background bundler config
├── vite.content.config.ts     # IIFE content script bundler config
└── vite.hosting.config.ts     # Firebase Hosting web sandbox bundler config
```

---

## Quick Start

### 1. Prerequisites
- **Node.js 20+** and **npm**
- **Google Chrome** (Desktop 139+ recommended for on-device Gemini Nano; works on earlier versions via Cloud Fallback)

### 2. Install & Configure Environment
```bash
git clone https://github.com/nyren-10/Zeroleak.git
cd Zeroleak
npm install
cp .env.example .env.local
```
Fill `.env.local` with your Firebase web app credentials (`VITE_FIREBASE_API_KEY`, `VITE_FIREBASE_AUTH_DOMAIN`, `VITE_FIREBASE_PROJECT_ID`, `VITE_FIREBASE_STORAGE_BUCKET`, `VITE_FIREBASE_MESSAGING_SENDER_ID`, `VITE_FIREBASE_APP_ID`).

### 3. Build & Load the Chrome Extension
```bash
npm run build
```
1. Open `chrome://extensions` in Chrome.
2. Enable **Developer mode** (top-right).
3. Click **Load unpacked** and select the generated `dist/` directory.
4. Click the **ZeroLeak** toolbar icon (or the floating `ZeroLeak activity` pill on any supported site) to open the **Privacy report** side panel.

### 4. Enable On-Device Gemini Nano (Optional — Auto-Falls Back to Cloud If Off)
1. Open `chrome://flags/#prompt-api-for-gemini-nano` and `chrome://flags/#optimization-guide-on-device-model` (`BypassPerfRequirement`) and set both to **Enabled**, then relaunch Chrome.
2. Open the **ZeroLeak** Side Panel and under **Scanner**, click **Download Gemini Nano** if prompted.

---

## Firebase Setup & Deployment

1. Authenticate with the Firebase CLI:
   ```bash
   npx -y firebase-tools@latest login
   ```
2. In **Firebase Console**:
   - Enable **Firebase AI Logic** (`Google AI` Gemini Developer API backend).
   - Enable **Anonymous** sign-in in **Authentication**.
   - Deploy **Firestore** rules (`firestore.rules`) and **Remote Config** defaults (`remote_config.json`).
   - Register your **App Check** debug token if running unpacked extensions locally.
3. Build and deploy the web sandbox to **Firebase Hosting**:
   ```bash
   npm run build:hosting
   npx -y firebase-tools@latest deploy --only hosting
   ```

---

## License

Licensed under the [Apache License 2.0](LICENSE).
