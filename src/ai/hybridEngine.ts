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
  minPromptLengthForAi: 12,
};

interface AiLeakItem {
  text: string;
  category: LeakCategory;
  reason: string;
  contextHint?: string;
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

function normalizeCategory(cat: string): LeakCategory {
  const upper = (cat || '').toUpperCase().trim() as LeakCategory;
  return VALID_CATEGORIES.has(upper) ? upper : 'SECRET';
}

function safeParseJson<T>(raw: string): T | null {
  try {
    const cleaned = raw
      .replace(/^```(?:json)?\s*/i, '')
      .replace(/\s*```$/i, '')
      .trim();
    return JSON.parse(cleaned) as T;
  } catch {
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
  maskingStyle: MaskingStyle = 'context-rich'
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

    if (shouldRunAi && ai) {
      try {
        const mode = forceOfflineOnly
          ? InferenceMode.ONLY_ON_DEVICE
          : InferenceMode.PREFER_ON_DEVICE;

        const leakSchema = Schema.object({
          properties: {
            entities: Schema.array({
              items: Schema.object({
                properties: {
                  text: Schema.string(),
                  category: Schema.enumString({
                    enum: ['PERSON', 'ORG', 'AMOUNT', 'EMAIL', 'PHONE', 'SECRET', 'LOCATION'],
                  }),
                  reason: Schema.string(),
                  contextHint: Schema.string(),
                },
              }),
            }),
          },
        });

        const model = getGenerativeModel(ai, {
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
                        reason: { type: 'string' },
                        contextHint: { type: 'string' },
                      },
                      required: ['text', 'category', 'reason', 'contextHint'],
                    },
                  },
                },
                required: ['entities'],
              },
            },
          },
        });

        const sensitivityHint =
          policy.sensitivityLevel === 'strict'
            ? 'Be strict: also flag project codenames, job titles paired with companies, dates, salaries, medical diagnoses/medications/patient IDs, and internal product names.'
            : 'Flag real names of people (e.g. Mrs. Verma), company/organization names, monetary amounts/salaries, specific cities/locations, medical conditions/medications/treatments/patient or bed numbers (e.g. insulin, bed 4), emails, phone numbers, credentials/API keys, and confidential business plans.';

        const instruction = `Extract exact sensitive substrings verbatim from the prompt for privacy masking.
${sensitivityHint}
For each item, give a 2-4 word non-identifying contextHint (e.g. "IT firm", "~5k INR", "medication", "patient name", "API key").
Return ONLY JSON: {"entities":[{"text":"exact substring","category":"PERSON|ORG|AMOUNT|EMAIL|PHONE|SECRET|LOCATION","reason":"brief reason","contextHint":"2-4 words"}]}.

Prompt:
"""
${promptText}
"""`;

        const result = await withTimeout(
          model.generateContent(instruction),
          25_000,
          'Hybrid scan'
        );
        const source = result.response.inferenceSource;
        const parsed = safeParseJson<{ entities?: AiLeakItem[] }>(result.response.text());

        if (parsed?.entities && Array.isArray(parsed.entities)) {
          aiCandidates = parsed.entities
            .filter((item) => item && typeof item.text === 'string' && item.text.trim().length > 1)
            .map((item) => ({
              original: item.text,
              category: normalizeCategory(item.category),
              reason: item.reason || 'Sensitive entity detected by AI',
              contextHint: item.contextHint,
              source:
                source === InferenceSource.IN_CLOUD ? 'cloud-fallback' : 'on-device-ai',
              confidence: 'medium',
            }));
        }

        if (source === InferenceSource.ON_DEVICE) {
          engineMode = 'on-device';
          modelLabel = 'Gemini Nano (On-Device)';
        } else {
          engineMode = 'cloud-fallback';
          modelLabel = `Gemini Cloud Fallback (${policy.fallbackModelName})`;
          note = 'Gemini Nano unavailable on this browser — Firebase AI Logic fell back to Cloud.';
        }
      } catch (err) {
        engineMode = 'local-regex-only';
        modelLabel = 'Offline Regex & Watchlist Guard';
        note =
          err instanceof Error
            ? `Local regex active (${err.message})`
            : 'On-device AI unavailable; running deterministic local regex guard.';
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
