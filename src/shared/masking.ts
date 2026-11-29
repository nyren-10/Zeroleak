import type { DetectedLeak, LeakCategory, MaskingStyle, RestoredLogItem } from './types';

export interface LeakCandidate {
  original: string;
  category: LeakCategory;
  reason: string;
  contextHint?: string;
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

function getNextCategoryIndex(
  prefix: string,
  existingTokenMap: Record<string, string>,
  counters: Record<string, number>
): number {
  if (counters[prefix] === undefined) {
    let maxIdx = 0;
    const re = new RegExp(`^\\[${prefix}_(\\d+)(?:\\s*\\([^\\]]*\\))?\\]$`);
    for (const key of Object.keys(existingTokenMap)) {
      const m = key.match(re);
      if (m) {
        maxIdx = Math.max(maxIdx, Number(m[1]));
      }
    }
    counters[prefix] = maxIdx;
  }
  counters[prefix] += 1;
  return counters[prefix];
}

/**
 * Deduplicates overlapping candidates, assigns sequential non-colliding placeholders
 * (preserving existing mappings across multi-turn chats), and optionally embeds a
 * safe context hint so external LLMs still produce high-relevance output.
 */
export function buildMaskedPrompt(
  originalPrompt: string,
  candidates: LeakCandidate[],
  existingTokenMap: Record<string, string> = {},
  maskingStyle: MaskingStyle = 'exact'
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

  // Map lowercase original -> existing placeholder base if already vaulted
  const existingByOriginal = new Map<string, string>();
  for (const [ph, orig] of Object.entries(existingTokenMap)) {
    existingByOriginal.set(orig.toLowerCase(), ph);
  }

  const uniqueMap = new Map<string, LeakCandidate>();
  for (const c of candidates) {
    const trimmed = c.original.trim();
    if (trimmed.length < 2) continue;
    if (/^\[[A-Z]+_\d+(?:\s*\([^\]]*\))?\]$/.test(trimmed)) continue;
    if (!originalPrompt.includes(trimmed)) continue;

    const key = trimmed.toLowerCase();
    const existing = uniqueMap.get(key);
    if (!existing) {
      uniqueMap.set(key, { ...c, original: trimmed });
    } else {
      // Preserve any contextHint while favoring deterministic sources
      const mergedHint = existing.contextHint || c.contextHint;
      const preferNew = c.source === 'custom-watchlist' || c.source === 'local-regex';
      uniqueMap.set(key, {
        ...(preferNew ? c : existing),
        original: trimmed,
        contextHint: mergedHint,
      });
    }
  }

  const sorted = Array.from(uniqueMap.values()).sort(
    (a, b) => b.original.length - a.original.length
  );

  const counters: Record<string, number> = {};
  const leaks: DetectedLeak[] = [];
  const tokenMap: Record<string, string> = {};
  let maskedPrompt = originalPrompt;

  const tempAssignments: Array<{ marker: string; placeholder: string }> = [];

  sorted.forEach((candidate, idx) => {
    const pattern = new RegExp(escapeRegExp(candidate.original), 'g');
    if (!pattern.test(maskedPrompt)) return;

    const prefix = CATEGORY_PREFIX[candidate.category] || 'SECRET';
    const reused = existingByOriginal.get(candidate.original.toLowerCase());
    let baseToken: string;

    if (reused) {
      // Strip any previous parenthetical hint to normalize base tag
      baseToken = reused.replace(/\s*\([^)]*\)\]/, ']');
    } else {
      const nextNum = getNextCategoryIndex(prefix, existingTokenMap, counters);
      baseToken = `[${prefix}_${nextNum}]`;
    }

    const cleanHint = candidate.contextHint?.replace(/[\[\]()]/g, '').trim();
    const placeholder =
      maskingStyle === 'context-rich' && cleanHint
        ? `${baseToken.slice(0, -1)} (${cleanHint})]`
        : baseToken;

    const marker = `__ZEROLEAK_TOK_${idx}_${Date.now()}__`;
    maskedPrompt = maskedPrompt.replace(pattern, marker);
    tempAssignments.push({ marker, placeholder });

    // Store both full placeholder and baseToken in tokenMap so Step 3 restores either!
    tokenMap[placeholder] = candidate.original;
    if (placeholder !== baseToken) {
      tokenMap[baseToken] = candidate.original;
    }

    leaks.push({
      id: `${prefix.toLowerCase()}-${idx}`,
      original: candidate.original,
      placeholder,
      category: candidate.category,
      reason: candidate.reason,
      contextHint: cleanHint,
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
 * Restores masked placeholders (both exact [PERSON_1] and context-rich [PERSON_1 (hint)])
 * back into their original words locally.
 */
export function restoreOriginalWords(
  text: string,
  tokenMap: Record<string, string>
): { restoredText: string; restoredCount: number; restoredItems: RestoredLogItem[] } {
  let restoredText = text;
  let restoredCount = 0;
  const restoredItems: RestoredLogItem[] = [];

  // Longest keys first so [ORG_1 (IT firm)] is matched before [ORG_1]
  const entries = Object.entries(tokenMap).sort((a, b) => b[0].length - a[0].length);

  for (const [placeholder, original] of entries) {
    const regex = new RegExp(escapeRegExp(placeholder), 'gi');
    const matches = restoredText.match(regex);
    if (matches && matches.length > 0) {
      restoredCount += matches.length;
      restoredText = restoredText.replace(regex, original);
      restoredItems.push({
        placeholder,
        original,
        restoredAt: Date.now(),
      });
    }
  }

  return { restoredText, restoredCount, restoredItems };
}

/**
 * Ensures Cloud Gemini rewrite did not accidentally drop or alter any [TOKEN] placeholder.
 */
export function verifyTokensPreserved(
  rewrittenText: string,
  tokenMap: Record<string, string>
): { tokensPreserved: boolean; missingTokens: string[] } {
  const missingTokens: string[] = [];
  // Only require the canonical placeholder keys (prefer longest form per original value)
  const requiredByOriginal = new Map<string, string>();
  for (const [ph, orig] of Object.entries(tokenMap)) {
    const prev = requiredByOriginal.get(orig);
    if (!prev || ph.length > prev.length) {
      requiredByOriginal.set(orig, ph);
    }
  }
  for (const placeholder of requiredByOriginal.values()) {
    const baseTag = placeholder.replace(/\s*\([^)]*\)\]/, ']');
    if (!rewrittenText.includes(placeholder) && !rewrittenText.includes(baseTag)) {
      missingTokens.push(placeholder);
    }
  }
  return {
    tokensPreserved: missingTokens.length === 0,
    missingTokens,
  };
}
