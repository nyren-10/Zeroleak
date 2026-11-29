# ZeroLeak — Complete Project Context & Architecture Guide

> **Hackathon:** Google Firebase `#BuildHybridAI` 2026  
> **Deadline:** November 30, 2026, 2:00 PM PT (December 1, 2026, 3:30 AM IST)  
> **Live Sandbox URL:** https://zeroleak-hybrid-26.web.app  
> **Firebase Project ID:** `bus-driver-8ae9e` (Web App: `ZeroLeak Hybrid AI`, App ID: `1:1006027688995:web:c9429241b96e48134e3596`)  
> **License:** Apache License 2.0 (`LICENSE`)

---

## 1. The Problem ZeroLeak Solves

### Real-World Pain
Professionals—especially in **Client Ops, HR, Finance, and Software Engineering**—copy-paste sensitive information into external AI chats (**ChatGPT, Claude, Gemini**) every day:
- Client names & organizations (`Siya`, `Infotech`)
- Salaries, invoices & budgets (`Rs. 5000`)
- Customer emails, phone numbers, API keys (`sk-live-...`), and internal bug logs

Once sent, that data leaves the user's device and resides on third-party servers. Existing PII-masking browser extensions only do **dumb syntax replacement** (`[PERSON_1]`, `[ORG_1]`, `[AMOUNT_1]`), which strips away domain and scale context and causes the external LLM to give generic, low-quality answers.

### Why Hybrid Inference Is Architecturally Essential
> *"You cannot send unmasked secrets to a cloud AI just to protect your privacy from cloud AI."*

ZeroLeak solves both **privacy** and **output quality** with **Firebase AI Logic Hybrid Inference**:
1. **On-device AI** runs locally first to inspect, flag, and mask secrets *before* anything leaves the browser.
2. **Context-Rich Masking** preserves safe non-identifying descriptors (e.g. `Infotech` → `[ORG_1 (IT services firm)]`, `Rs. 5000` → `[AMOUNT_1 (~few thousand INR range)]`) so the external LLM still gives high-relevance answers without seeing real identities.
3. **Opt-in Cloud AI** runs *only* with explicit user consent on the **already-masked draft** to catch indirect re-identification ("mosaic") clues and optimize phrasing.
4. **Local Auto-Restore** swaps placeholders back into original words inside the LLM's reply right on the user's screen.

---

## 2. The 3-Step Runtime Data Flow

Example prompt typed directly in ChatGPT / Claude / Gemini / Live Sandbox:
> `"Write a polite payment reminder to Siya for Rs. 5000 pending from Infotech since October."`

### Step 1 — Local Flag & Mask (0 Bytes Leave Device in Local Mode)
- Typing or hitting `Enter` / `Send` triggers **`src/content/index.ts`** (capture-phase event listeners intercept submission *before* the webpage sends it).
- **`src/ai/localRegex.ts`** runs a deterministic 0ms offline pass (API keys, emails, currency amounts, phone numbers, IDs, contextual name/org heuristics, and custom Firestore watchlist rules).
- **`src/ai/hybridEngine.ts` (`scanPromptLocally`)** calls Firebase AI Logic with **`InferenceMode.PREFER_ON_DEVICE`**:
  - If Chrome has **Gemini Nano** ready, inference executes **on-device** (`InferenceSource.ON_DEVICE`), extracting semantic entities + safe `contextHint` descriptors.
  - If Gemini Nano is not available on the user's device, Firebase AI Logic automatically falls back to **Cloud Gemini (`gemini-3.5-flash-lite`)** (`InferenceSource.IN_CLOUD`), unless the user enables **`Strict Local`** mode (which restricts to `ONLY_ON_DEVICE` + 0ms local regex).
- **`src/shared/masking.ts` (`buildMaskedPrompt`)** deduplicates matches, preserves multi-turn placeholder numbering across messages, and stores the `placeholder → original` mapping strictly in `chrome.storage.local` (`zeroleak_token_map`).

### Step 2 — User Consent Gate + Cloud Mosaic Audit & Rewrite (Opt-In)
- ZeroLeak pauses submission and shows an inline card on the page (and mirrors in the Side Panel):
  - **`Mask & Send Now`** — replaces the chatbox text with the masked draft and submits immediately with **zero** Step 2 cloud calls.
  - **`Cloud Check & Rewrite`** *(Opt-in)* — calls `runCloudMosaicAudit` (`InferenceMode.ONLY_IN_CLOUD` with `gemini-3.5-flash-lite` via Remote Config):
    - Sends **only** the masked draft (never original words or `tokenMap`).
    - Evaluates re-identification / mosaic risk (`low` / `medium` / `high`) and warns if remaining unmasked context could still identify someone.
    - Rewrites the prompt for higher LLM clarity while `verifyTokensPreserved` guarantees every `[TOKEN]` stays intact.
  - **`Send Original`** — bypasses once if the user wants to send unmasked.

### Step 3 — Local Auto-Restore on LLM Output
- When the LLM responds using `[PERSON_1]`, `[AMOUNT_1]`, `[ORG_1]`, a debounced `MutationObserver` + `TreeWalker` in `src/content/index.ts` calls `restoreOriginalWords` (`src/shared/masking.ts`).
- Restores original words (`Siya`, `Rs. 5000`, `Infotech`) inside rendered response text nodes while skipping `<textarea>`, `<input>`, `[contenteditable="true"]`, and `[data-zeroleak-keep-masked="true"]` so sent user bubbles remain visually masked.
- Displays a toast notification and updates the **Recently Restored Locally** log in the Side Panel.

---

## 3. Gemini Nano Behavior: Manual Install vs. Automatic Fallback

- **Do users have to manually install Gemini Nano?** **No.** Users on any browser/hardware can install and use ZeroLeak immediately:
  - If Gemini Nano is **available** in Chrome Desktop (v139+), `InferenceMode.PREFER_ON_DEVICE` runs locally inside Chrome's built-in Prompt API (`LanguageModel`).
  - If Gemini Nano is **not downloaded or unsupported**, Firebase AI Logic automatically falls back to Cloud Gemini (`gemini-3.5-flash-lite`), and the UI badge transparently shows **`Gemini Cloud Fallback (gemini-3.5-flash-lite)`**.
  - Meanwhile, the **0ms Local Regex & Watchlist Guard** (`src/ai/localRegex.ts`) always runs locally offline on every device.
- **How to enable true On-Device Gemini Nano in Chrome Desktop (v139+) for local/offline demos:**
  1. Open `chrome://flags/#prompt-api-for-gemini-nano` → **Enabled**
  2. Open `chrome://flags/#optimization-guide-on-device-model` → **Enabled BypassPerfRequirement**
  3. Relaunch Chrome, open the ZeroLeak Side Panel → **Firebase** tab → click **Initialize / Download On-Device Gemini Nano** (calls `model.initializeDeviceModel()`).

---

## 4. Firebase Products Used

| Firebase Product | Configuration & Purpose |
|---|---|
| **Firebase AI Logic** | Core hybrid SDK (`firebase/ai` `GoogleAIBackend`). `PREFER_ON_DEVICE` for Step 1 local scanning; `ONLY_IN_CLOUD` (`gemini-3.5-flash-lite`) for opt-in Step 2 Mosaic Audit & Rewrite; `Schema` structured JSON outputs; `result.response.inferenceSource` for live badge truth. |
| **Firebase App Check** | Configured in `src/firebase/config.ts` with debug token support (`self.FIREBASE_APPCHECK_DEBUG_TOKEN`) for MV3 extension safety and registered in Firebase Console. |
| **Firebase Authentication** | Anonymous guest sync + Email/Password enabled (`src/firebase/services.ts`). |
| **Cloud Firestore** | Stores **only** user-defined custom watchlist rules (`watchlist`) and anonymized counters (`totalPromptsProtected`, `totalSecretsMasked`, `onDeviceScans`, `cloudAudits`, `responsesRestored`) under `users/{uid}` — strict schema validation in `firestore.rules` blocks any raw prompt storage. |
| **Firebase Remote Config** | Dynamically updates `zeroleak_cloud_model`, `zeroleak_fallback_model`, `zeroleak_sensitivity` (`standard` \| `strict`), and `zeroleak_enable_mosaic_audit` from `remote_config.json`. |
| **Firebase Hosting** | Serves the live interactive test sandbox and 3-scenario demo playground at https://zeroleak-hybrid-26.web.app (`hosting/`). |

---

## 5. Complete Codebase Map

| Path | Role |
|---|---|
| `public/manifest.json` | Chrome Extension Manifest V3 (`sidePanel`, `storage`, `activeTab`, `content_scripts`, `background`, `icons`) |
| `public/icons/` | Generated PNG icons (`icon16.png`, `icon48.png`, `icon128.png`) |
| `src/shared/types.ts` | Shared TypeScript interfaces (`DetectedLeak`, `LocalScanResult`, `CloudAuditResult`, `MaskingStyle`, `ExtensionMessage`, etc.) |
| `src/shared/masking.ts` | `buildMaskedPrompt` (multi-turn safe numbering + context-rich tokens), `restoreOriginalWords`, `verifyTokensPreserved` |
| `src/ai/localRegex.ts` | 0ms deterministic offline scanner (API keys, emails, currencies, phones, IDs, org/person cues, custom watchlist) |
| `src/ai/hybridEngine.ts` | `scanPromptLocally`, `runCloudMosaicAudit`, `checkChromeOnDeviceAvailability`, `warmUpOnDeviceModel` |
| `src/firebase/config.ts` | Initializes Firebase App, App Check, AI Logic, Auth, Firestore, Remote Config from `VITE_FIREBASE_*` env vars |
| `src/firebase/services.ts` | Auth helpers, Remote Config fetch/activate, Firestore watchlist & stats sync |
| `src/background/index.ts` | MV3 Service Worker relaying drafts, opening Side Panel, syncing token maps & stats |
| `src/content/index.ts` | Webpage input tracker, Send-interception guard, inline Pause/Mask card, floating pill, Step 3 DOM auto-restorer |
| `src/sidepanel/App.tsx` | Chrome Side Panel React UI (`Live Shield`, `Watchlist`, `Firebase` tabs + `Context-Rich` / `Exact` toggle) |
| `hosting/src/App.tsx` | Live hosted web sandbox with 3 one-click use-case presets (Client Email, Salary/HR Analysis, Dev Bug & API Key) |
| `vite.config.ts` | Builds Side Panel + Background Worker into `dist/` |
| `vite.content.config.ts` | Builds `src/content/index.ts` as a self-contained IIFE `dist/content.js` |
| `vite.hosting.config.ts` | Builds `hosting/` into `hosting/dist/` |
| `firebase.json` / `.firebaserc` | Multi-site Hosting (`zeroleak-hybrid-26`), Firestore rules, Remote Config, Auth config |
| `firestore.rules` | Owner-only `/users/{userId}` schema-validated security rules |
| `remote_config.json` | Remote Config defaults (`gemini-3.5-flash-lite`, `standard`, `true`) |
| `.env.example` / `.env.local` | Firebase config template (`.env.local` is gitignored) |
| `LICENSE` | Apache License 2.0 |
| `README.md` | Setup, Chrome loading, Firebase provisioning, and deployment guide |

---

## 6. Build & Deploy Commands

```bash
# Install dependencies
npm install

# Typecheck & build Chrome Extension into dist/
npm run build

# Build Firebase Hosting sandbox into hosting/dist/
npm run build:hosting

# Deploy Hosting / Rules / Remote Config (set NODE_OPTIONS on Windows if IPv6 DNS times out)
$env:NODE_OPTIONS="--dns-result-order=ipv4first"
npx -y firebase-tools@latest deploy --only hosting --project bus-driver-8ae9e
npx -y firebase-tools@latest deploy --only firestore:rules,remoteconfig --project bus-driver-8ae9e
```

---

## 7. Team Collaboration Guide (2 Laptops)

- **Never commit `.env.local`** (already in `.gitignore`); share it privately with your teammate.
- **Clean ownership split to avoid Git conflicts:**
  - **Laptop 1:** `src/content/`, `src/ai/`, `src/shared/`
  - **Laptop 2:** `src/sidepanel/`, `hosting/`, `README.md`, Demo Video, Devpost submission
- **Workflow:** `git pull origin main` → edit within your folder → `npm run build` → `git add . && git commit -m "..." && git push`.

---

## 8. Final Hackathon Submission Checklist (Before Nov 30, 2:00 PM PT)

- [x] Chrome Extension built with Firebase AI Logic hybrid inference (`InferenceMode.PREFER_ON_DEVICE`)
- [x] Firebase App Check, Auth, Firestore, Remote Config, and Hosting configured & deployed
- [x] Live hosted URL ready: https://zeroleak-hybrid-26.web.app
- [x] Apache 2.0 `LICENSE` present at repo root
- [ ] Verify end-to-end flow on `zeroleak-hybrid-26.web.app` and ChatGPT/Gemini (online + offline/strict local)
- [ ] Push to a **public GitHub repository** (confirm Apache 2.0 badge appears at top of repo)
- [ ] Record & upload **≤ 3-minute English demo video** to YouTube (public) showing:
  1. Typing sensitive prompt in chatbox → automatic Send block
  2. Context-Rich vs Exact masking locally (and offline/Nano mode proof)
  3. Opt-in Cloud Mosaic Audit & Rewrite (`inferenceSource` / Firebase AI Logic)
  4. LLM reply auto-restoring original words locally on screen
- [ ] Submit Devpost entry under **Web / Chrome** with GitHub URL, Hosting URL, YouTube video, and description
