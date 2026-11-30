import {
  getGenerativeModel,
  InferenceMode,
  InferenceSource,
  Schema,
} from 'firebase/ai';
import { getFirebaseAI } from '../firebase/config';
import { runLocalRegexAndWatchlist } from './localRegex';
import {
  buildMaskedPrompt,
  verifyTokensPreserved,
  type LeakCandidate,
} from '../shared/masking';
import type {
  CloudAuditResult,
  CustomRule,
  LeakCategory,
  LocalScanResult,
  MaskingStyle,
  RemotePolicyConfig,
} from '../shared/types';

export const DEFAULT_POLICY: RemotePolicyConfig = {
  cloudModelName: 'gemini-3.5-flash-lite',
  fallbackModelName: 'gemini-3.5-flash-lite',
  sensitivityLevel: 'standard',
  enableMosaicAudit: true,
  minPromptLengthForAi: 6,
};

interface AiLeakItem {
  text?: string;
  t?: string;
  category?: string;
  c?: string;
  reason?: string;
  contextHint?: string;
  h?: string;
}

const VALID_CATEGORIES = new Set<LeakCategory>([
  'PERSON',
  'ORG',
  'AMOUNT',
  'EMAIL',
  'PHONE',
  'SECRET',
  'LOCATION',
  'CUSTOM',
]);

function normalizeCategory(cat: string | undefined): LeakCategory {
  const upper = (cat || '').toUpperCase().trim() as LeakCategory;
  return VALID_CATEGORIES.has(upper) ? upper : 'SECRET';
}

const CATEGORY_REASONS: Record<LeakCategory, string> = {
  PERSON: 'Personal name detected by AI',
  ORG: 'Organization / company detected by AI',
  AMOUNT: 'Financial / monetary amount detected by AI',
  EMAIL: 'Email address detected by AI',
  PHONE: 'Phone number detected by AI',
  SECRET: 'Sensitive secret, ID, or health detail detected by AI',
  LOCATION: 'Location / address detected by AI',
  CUSTOM: 'Sensitive term detected by AI',
};

function safeParseJson<T>(raw: string): T | null {
  const cleaned = raw
    .replace(/^```(?:json)?\s*/i, '')
    .replace(/\s*```$/i, '')
    .trim();
  try {
    return JSON.parse(cleaned) as T;
  } catch {
    // Recover JSON object/array even if the model added prose before/after
    const objStart = cleaned.indexOf('{');
    const objEnd = cleaned.lastIndexOf('}');
    if (objStart !== -1 && objEnd > objStart) {
      try {
        return JSON.parse(cleaned.slice(objStart, objEnd + 1)) as T;
      } catch {
        // Fall through
      }
    }
    const arrStart = cleaned.indexOf('[');
    const arrEnd = cleaned.lastIndexOf(']');
    if (arrStart !== -1 && arrEnd > arrStart) {
      try {
        const arr = JSON.parse(cleaned.slice(arrStart, arrEnd + 1));
        if (Array.isArray(arr)) {
          return { entities: arr } as unknown as T;
        }
      } catch {
        // Fall through
      }
    }
    return null;
  }
}

export async function checkChromeOnDeviceAvailability(): Promise<
  'available' | 'downloadable' | 'downloading' | 'unavailable'
> {
  try {
    const lm = (
      globalThis as unknown as { LanguageModel?: { availability?: () => Promise<string> } }
    ).LanguageModel;
    if (lm && typeof lm.availability === 'function') {
      const status = await lm.availability();
      if (
        status === 'available' ||
        status === 'downloadable' ||
        status === 'downloading'
      ) {
        return status;
      }
      return 'unavailable';
    }
  } catch {
    // Ignore probe errors
  }
  return 'unavailable';
}

export async function warmUpOnDeviceModel(
  policy: RemotePolicyConfig = DEFAULT_POLICY,
  onProgress?: (pct: number) => void
): Promise<{ ready: boolean; message: string }> {
  const ai = getFirebaseAI();
  if (!ai) {
    return { ready: false, message: 'Configure Firebase first to initialize hybrid model.' };
  }
  try {
    const model = getGenerativeModel(ai, {
      mode: InferenceMode.PREFER_ON_DEVICE,
      inCloudParams: { model: policy.fallbackModelName },
    });
    await model.initializeDeviceModel((progress) => {
      if (onProgress) onProgress(Math.round(progress * 100));
    });
    return { ready: true, message: 'On-device Gemini Nano is ready!' };
  } catch (err) {
    return {
      ready: false,
      message:
        err instanceof Error
          ? err.message
          : 'On-device model unavailable on this device; hybrid SDK will use cloud fallback.',
    };
  }
}

function withTimeout<T>(promise: Promise<T>, ms: number, label: string): Promise<T> {
  return new Promise<T>((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error(`${label} timed out after ${Math.round(ms / 1000)}s`)), ms);
    promise.then(
      (val) => {
        clearTimeout(timer);
        resolve(val);
      },
      (err) => {
        clearTimeout(timer);
        reject(err);
      }
    );
  });
}

let inFlightScanPromise: Promise<LocalScanResult> | null = null;
let inFlightScanKey = '';
let activeInferencePromise: Promise<unknown> | null = null;
let submitTicketCounter = 0;

/**
 * STEP 1: Flag sensitive data locally via Hybrid Inference (PREFER_ON_DEVICE)
 * combined with 0ms local regex + custom watchlist rules.
 */
export async function scanPromptLocally(
  promptText: string,
  customRules: CustomRule[] = [],
  policy: RemotePolicyConfig = DEFAULT_POLICY,
  forceOfflineOnly = false,
  existingTokenMap: Record<string, string> = {},
  maskingStyle: MaskingStyle = 'context-rich',
  priority: 'live' | 'submit' = 'submit'
): Promise<LocalScanResult> {
  const key = `${promptText}::${maskingStyle}::${forceOfflineOnly}`;
  if (inFlightScanPromise && inFlightScanKey === key) {
    return inFlightScanPromise;
  }

  const run = async (): Promise<LocalScanResult> => {
    const start = performance.now();
    const regexCandidates = runLocalRegexAndWatchlist(promptText, customRules);
    let aiCandidates: LeakCandidate[] = [];

    let engineMode: LocalScanResult['engine']['mode'] = 'local-regex-only';
    let modelLabel = 'Offline Regex & Watchlist Guard';
    let note: string | undefined;

    const ai = getFirebaseAI();
    const shouldRunAi =
      ai !== null && promptText.trim().length >= policy.minPromptLengthForAi;

    const mySubmitTicket = priority === 'submit' ? ++submitTicketCounter : submitTicketCounter;

    // Never let background typing debounces pile up behind Gemini Nano
    if (priority === 'live' && activeInferencePromise) {
      const { maskedPrompt, leaks, tokenMap } = buildMaskedPrompt(
        promptText,
        regexCandidates,
        existingTokenMap,
        maskingStyle
      );
      return {
        originalPrompt: promptText,
        maskedPrompt,
        leaks,
        tokenMap,
        maskingStyle,
        engine: {
          mode: 'local-regex-only',
          modelLabel: 'Offline Regex & Watchlist Guard',
          latencyMs: Math.round(performance.now() - start),
          note: 'Skipped background AI pre-scan while active inference is running.',
        },
        scannedAt: Date.now(),
      };
    }

    if (shouldRunAi && ai) {
      try {
        // Wait for any currently-running inference call to finish cleanly instead of colliding
        if (activeInferencePromise) {
          await activeInferencePromise.catch(() => {});
        }
        // If a newer submit request superseded a live scan while waiting, bail early
        if (priority === 'live' && mySubmitTicket !== submitTicketCounter) {
          const { maskedPrompt, leaks, tokenMap } = buildMaskedPrompt(
            promptText,
            regexCandidates,
            existingTokenMap,
            maskingStyle
          );
          return {
            originalPrompt: promptText,
            maskedPrompt,
            leaks,
            tokenMap,
            maskingStyle,
            engine: {
              mode: 'local-regex-only',
              modelLabel: 'Offline Regex & Watchlist Guard',
              latencyMs: Math.round(performance.now() - start),
              note: 'Superseded by prompt submission.',
            },
            scannedAt: Date.now(),
          };
        }

        const leakSchema = Schema.object({
          properties: {
            entities: Schema.array({
              items: Schema.object({
                properties: {
                  text: Schema.string(),
                  category: Schema.enumString({
                    enum: ['PERSON', 'ORG', 'AMOUNT', 'EMAIL', 'PHONE', 'SECRET', 'LOCATION'],
                  }),
                  contextHint: Schema.string(),
                },
              }),
            }),
          },
        });

        const sensitivityHint =
          policy.sensitivityLevel === 'strict'
            ? 'Strict mode: also mask job titles with orgs, dates, codenames, and indirect personal details.'
            : 'Mask ALL sensitive items across English, Hinglish, and mixed languages.';

        // Compact, high-signal prompt so on-device Nano prefill + JSON decode stays fast (2-5s)
        const instruction = `Extract EVERY sensitive/private substring verbatim from the prompt as JSON so it can be masked.
Categories:
- PERSON: real names (patients, employees, doctors, clients, even lowercase)
- ORG: companies, employers, hospitals, banks, schools, project codenames
- LOCATION: cities, addresses, ZIP/PIN codes, hospital beds/wards
- AMOUNT: salaries, prices, budgets, bank balances, revenue (any currency or bare figures)
- PHONE / EMAIL: phone numbers, emails, UPI IDs
- SECRET: API keys, passwords, tokens, DB URIs, PAN/Aadhaar/SSN/cards/IFSC/patient IDs, medical PHI (diseases, diagnoses, drugs, dosages, lab results), confidential HR/legal/business info (layoffs, NDAs)
Rules: Copy "text" verbatim. Skip generic task words ("summarize", "expect", "format") and language names ("English", "Hinglish"). ${sensitivityHint}
Return ONLY JSON: {"entities":[{"text":"...","category":"PERSON|ORG|LOCATION|AMOUNT|PHONE|EMAIL|SECRET","contextHint":"2-3 words"}]}

Examples:
"Patient bed 4, Mrs. Verma, takes metformin 500mg for diabetes." -> {"entities":[{"text":"bed 4","category":"LOCATION","contextHint":"hospital bed"},{"text":"Mrs. Verma","category":"PERSON","contextHint":"patient name"},{"text":"metformin 500mg","category":"SECRET","contextHint":"medication"},{"text":"diabetes","category":"SECRET","contextHint":"diagnosis"}]}
"Siya ko 5000 rupaye bhejo Infotech se; UPI siya@okbank" -> {"entities":[{"text":"Siya","category":"PERSON","contextHint":"recipient name"},{"text":"5000 rupaye","category":"AMOUNT","contextHint":"~5k INR"},{"text":"Infotech","category":"ORG","contextHint":"company name"},{"text":"siya@okbank","category":"SECRET","contextHint":"UPI ID"}]}

Prompt:
"""
${promptText}
"""`;

        const createModel = (
          mode: InferenceMode,
          useResponseConstraint: boolean
        ) =>
          getGenerativeModel(ai, {
            mode,
            inCloudParams: {
              model: policy.fallbackModelName,
              generationConfig: {
                temperature: 0.1,
                responseMimeType: 'application/json',
                responseSchema: leakSchema,
              },
            },
            onDeviceParams: {
              createOptions: {
                expectedInputs: [{ type: 'text', languages: ['en'] }],
                expectedOutputs: [{ type: 'text', languages: ['en'] }],
              },
              ...(useResponseConstraint
                ? {
                    promptOptions: {
                      responseConstraint: {
                        type: 'object',
                        properties: {
                          entities: {
                            type: 'array',
                            items: {
                              type: 'object',
                              properties: {
                                text: { type: 'string' },
                                category: { type: 'string' },
                                contextHint: { type: 'string' },
                              },
                              required: ['text', 'category'],
                            },
                          },
                        },
                        required: ['entities'],
                      },
                    },
                  }
                : {}),
            },
          });

        const timeoutMs = priority === 'submit' ? 18_000 : 12_000;
        let result;
        const primaryMode = forceOfflineOnly
          ? InferenceMode.ONLY_ON_DEVICE
          : InferenceMode.PREFER_ON_DEVICE;

        // Tier 1: On-device preferred (with structured responseConstraint)
        try {
          const run1 = withTimeout(
            createModel(primaryMode, true).generateContent(instruction),
            timeoutMs,
            'On-device AI'
          );
          activeInferencePromise = run1;
          result = await run1;
        } catch (err1) {
          console.warn('[ZeroLeak] Tier 1 AI attempt failed:', err1);
          // Tier 2: Retry on-device WITHOUT responseConstraint (avoids Chrome grammar errors/stalls)
          try {
            const run2 = withTimeout(
              createModel(primaryMode, false).generateContent(instruction),
              12_000,
              'On-device AI (unconstrained)'
            );
            activeInferencePromise = run2;
            result = await run2;
          } catch (err2) {
            console.warn('[ZeroLeak] Tier 2 AI attempt failed:', err2);
            if (forceOfflineOnly) {
              throw err2;
            }
            // Tier 3: Explicit Firebase AI Logic Cloud Fallback so AI NEVER gives up silently!
            const run3 = withTimeout(
              createModel(InferenceMode.ONLY_IN_CLOUD, false).generateContent(instruction),
              15_000,
              'Cloud AI fallback'
            );
            activeInferencePromise = run3;
            result = await run3;
          }
        }

        const source = result.response.inferenceSource;
        const rawText = result.response.text();
        const parsed = safeParseJson<{ entities?: AiLeakItem[]; items?: AiLeakItem[] }>(rawText);
        const list = Array.isArray(parsed?.entities)
          ? parsed.entities
          : Array.isArray(parsed?.items)
            ? parsed.items
            : [];

        if (list.length > 0) {
          aiCandidates = list
            .map((item) => {
              const textVal = (item?.text ?? item?.t ?? '').trim();
              const cat = normalizeCategory(item?.category ?? item?.c);
              return {
                original: textVal,
                category: cat,
                reason: item?.reason || CATEGORY_REASONS[cat],
                contextHint: item?.contextHint ?? item?.h,
                source:
                  source === InferenceSource.IN_CLOUD
                    ? ('cloud-fallback' as const)
                    : ('on-device-ai' as const),
                confidence: 'medium' as const,
              };
            })
            .filter((c) => c.original.length > 1);
        }

        if (source === InferenceSource.ON_DEVICE) {
          engineMode = 'on-device';
          modelLabel = 'Gemini Nano (On-Device)';
        } else {
          engineMode = 'cloud-fallback';
          modelLabel = `Gemini Cloud Fallback (${policy.fallbackModelName})`;
          note = 'Gemini Nano unavailable/busy — Firebase AI Logic used Cloud Fallback.';
        }
      } catch (err) {
        console.warn('[ZeroLeak] All AI tiers fell back to local regex:', err);
        engineMode = 'local-regex-only';
        modelLabel = 'Offline Regex & Watchlist Guard';
        note =
          err instanceof Error
            ? `AI unavailable (${err.message})`
            : 'On-device & cloud AI unavailable; running local regex guard.';
      } finally {
        activeInferencePromise = null;
      }
    } else if (!ai) {
      note = 'Firebase not configured yet — running local regex & watchlist guard.';
    }

    const combined = [...regexCandidates, ...aiCandidates];
    const { maskedPrompt, leaks, tokenMap } = buildMaskedPrompt(
      promptText,
      combined,
      existingTokenMap,
      maskingStyle
    );
    const latencyMs = Math.round(performance.now() - start);

    return {
      originalPrompt: promptText,
      maskedPrompt,
      leaks,
      tokenMap,
      maskingStyle,
      engine: {
        mode: engineMode,
        modelLabel,
        latencyMs,
        note,
      },
      scannedAt: Date.now(),
    };
  };

  inFlightScanKey = key;
  inFlightScanPromise = run().finally(() => {
    if (inFlightScanKey === key) {
      inFlightScanPromise = null;
      inFlightScanKey = '';
    }
  });
  return inFlightScanPromise;
}

/**
 * STEP 2 (Opt-In Only): Sends ONLY the already-masked prompt (never original secrets!)
 * to Cloud Gemini via Firebase AI Logic to check for remaining re-identification clues
 * and rewrite the prompt clearly while preserving every [TOKEN] placeholder.
 */
export async function runCloudMosaicAudit(
  maskedPrompt: string,
  tokenMap: Record<string, string>,
  policy: RemotePolicyConfig = DEFAULT_POLICY
): Promise<CloudAuditResult> {
  const start = performance.now();
  const ai = getFirebaseAI();
  if (!ai) {
    throw new Error('Firebase AI Logic is not configured yet.');
  }

  // Deduplicate canonical tokens to preserve
  const canonicalTokens = Array.from(
    new Set(
      Object.keys(tokenMap).filter((k) => maskedPrompt.includes(k))
    )
  );

  const auditSchema = Schema.object({
    properties: {
      riskLevel: Schema.enumString({ enum: ['low', 'medium', 'high'] }),
      reidentificationWarnings: Schema.array({ items: Schema.string() }),
      rewrittenMaskedPrompt: Schema.string(),
      explanation: Schema.string(),
    },
  });

  const model = getGenerativeModel(ai, {
    mode: InferenceMode.ONLY_IN_CLOUD,
    inCloudParams: {
      model: policy.cloudModelName,
      generationConfig: {
        temperature: 0.2,
        responseMimeType: 'application/json',
        responseSchema: auditSchema,
      },
    },
  });

  const prompt = `You are a Privacy & Re-Identification Auditor.
The user already masked sensitive values locally into placeholders: ${canonicalTokens.join(', ') || 'none'}.
You NEVER see the real words—only the masked draft below.

Tasks:
1. Check if remaining unmasked context (unique job titles, niche cities, exact dates, rare events) creates a "mosaic / re-identification risk" that could still expose who or what this is about.
2. Rewrite the masked draft so the external LLM gives the HIGHEST quality, most relevant answer while STRICTLY keeping every placeholder token verbatim (${canonicalTokens.join(', ')}). Also instruct the target LLM in the rewritten prompt to reuse these exact placeholders (like [PERSON_1], [ORG_1]) in any email/note it drafts so our local extension restores them automatically. Never drop, rename, or remove bracketed tokens.

Masked prompt to audit:
"""
${maskedPrompt}
"""`;

  const result = await withTimeout(
    model.generateContent(prompt),
    15_000,
    'Cloud Mosaic Audit'
  );
  const parsed = safeParseJson<{
    riskLevel?: 'low' | 'medium' | 'high';
    reidentificationWarnings?: string[];
    rewrittenMaskedPrompt?: string;
    explanation?: string;
  }>(result.response.text());

  const rewritten = parsed?.rewrittenMaskedPrompt?.trim() || maskedPrompt;
  const verification = verifyTokensPreserved(rewritten, tokenMap);

  return {
    riskLevel: parsed?.riskLevel || 'low',
    reidentificationWarnings: Array.isArray(parsed?.reidentificationWarnings)
      ? parsed.reidentificationWarnings
      : [],
    rewrittenMaskedPrompt: verification.tokensPreserved ? rewritten : maskedPrompt,
    tokensPreserved: verification.tokensPreserved,
    missingTokens: verification.missingTokens,
    explanation: parsed?.explanation || 'Cloud mosaic audit complete.',
    modelUsed: policy.cloudModelName,
    latencyMs: Math.round(performance.now() - start),
  };
}
