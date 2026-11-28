import type { DetectedLeak, LeakCategory } from './types';

export interface LeakCandidate {
  original: string;
  category: LeakCategory;
  reason: string;
  source: DetectedLeak['source'];
  confidence: DetectedLeak['confidence'];
}

const CATEGORY_PREFIX: Record<LeakCategory, string> = {
  PERSON: 'PERSON',
  ORG: 'ORG',
  AMOUNT: 'AMOUNT',
  EMAIL: 'EMAIL',
  PHONE: 'PHONE',
  SECRET: 'SECRET',
  LOCATION: 'LOCATION',
  CUSTOM: 'CUSTOM',
};

function escapeRegExp(str: string): string {
  return str.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

/**
 * Deduplicates overlapping candidates, assigns sequential placeholders like [PERSON_1],
 * and returns the masked text alongside the reversible local-only tokenMap.
 */
export function buildMaskedPrompt(
  originalPrompt: string,
  candidates: LeakCandidate[]
): {
  maskedPrompt: string;
  leaks: DetectedLeak[];
  tokenMap: Record<string, string>;
} {
  if (!originalPrompt.trim() || candidates.length === 0) {
    return {
      maskedPrompt: originalPrompt,
      leaks: [],
      tokenMap: {},
    };
  }

  // Deduplicate by lowercase original string, preferring longer matches and regex/custom high-confidence
  const uniqueMap = new Map<string, LeakCandidate>();
  for (const c of candidates) {
    const trimmed = c.original.trim();
    if (trimmed.length < 2) continue;
    // Ignore placeholders if text already contains them
    if (/^\[[A-Z]+_\d+\]$/.test(trimmed)) continue;
    // Only keep candidates that actually exist in the prompt
    if (!originalPrompt.includes(trimmed)) continue;

    const key = trimmed.toLowerCase();
    const existing = uniqueMap.get(key);
    if (!existing) {
      uniqueMap.set(key, { ...c, original: trimmed });
    } else if (c.source === 'custom-watchlist' || c.source === 'local-regex') {
      uniqueMap.set(key, { ...c, original: trimmed });
    }
  }

  // Sort longest-first so "Infotech Pvt Ltd" is matched before "Infotech"
  const sorted = Array.from(uniqueMap.values()).sort(
    (a, b) => b.original.length - a.original.length
  );

  const counters: Record<string, number> = {};
  const leaks: DetectedLeak[] = [];
  const tokenMap: Record<string, string> = {};
  let maskedPrompt = originalPrompt;

  // Replace using temporary unique markers first so one replacement never triggers inside another
  const tempAssignments: Array<{ marker: string; placeholder: string }> = [];

  sorted.forEach((candidate, idx) => {
    const pattern = new RegExp(escapeRegExp(candidate.original), 'g');
    if (!pattern.test(maskedPrompt)) return;

    const prefix = CATEGORY_PREFIX[candidate.category] || 'SECRET';
    counters[prefix] = (counters[prefix] || 0) + 1;
    const placeholder = `[${prefix}_${counters[prefix]}]`;
    const marker = `__ZEROLEAK_TOK_${idx}_${Date.now()}__`;

    maskedPrompt = maskedPrompt.replace(pattern, marker);
    tempAssignments.push({ marker, placeholder });

    tokenMap[placeholder] = candidate.original;
    leaks.push({
      id: `${prefix.toLowerCase()}-${counters[prefix]}-${idx}`,
      original: candidate.original,
      placeholder,
      category: candidate.category,
      reason: candidate.reason,
      source: candidate.source,
      confidence: candidate.confidence,
    });
  });

  for (const { marker, placeholder } of tempAssignments) {
    maskedPrompt = maskedPrompt.split(marker).join(placeholder);
  }

  return { maskedPrompt, leaks, tokenMap };
}

/**
 * Restores masked placeholders back into their original words locally.
 */
export function restoreOriginalWords(
  text: string,
  tokenMap: Record<string, string>
): { restoredText: string; restoredCount: number } {
  let restoredText = text;
  let restoredCount = 0;

  for (const [placeholder, original] of Object.entries(tokenMap)) {
    const regex = new RegExp(escapeRegExp(placeholder), 'gi');
    const matches = restoredText.match(regex);
    if (matches && matches.length > 0) {
      restoredCount += matches.length;
      restoredText = restoredText.replace(regex, original);
    }
  }

  return { restoredText, restoredCount };
}

/**
 * Ensures Cloud Gemini rewrite did not accidentally drop or alter any [TOKEN] placeholder.
 */
export function verifyTokensPreserved(
  rewrittenText: string,
  tokenMap: Record<string, string>
): { tokensPreserved: boolean; missingTokens: string[] } {
  const missingTokens: string[] = [];
  for (const placeholder of Object.keys(tokenMap)) {
    if (!rewrittenText.includes(placeholder)) {
      missingTokens.push(placeholder);
    }
  }
  return {
    tokensPreserved: missingTokens.length === 0,
    missingTokens,
  };
}
