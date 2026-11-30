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

const GENERIC_TASK_STOPWORDS = new Set([
  'summarize', 'summarise', 'explain', 'compare', 'write', 'draft', 'rewrite',
  'check', 'review', 'analyze', 'analyse', 'help', 'please', 'thanks', 'thank',
  'note', 'notes', 'text', 'prompt', 'email', 'message', 'letter', 'report',
  'the', 'this', 'that', 'these', 'those', 'here', 'there', 'today', 'tomorrow',
  'yesterday', 'years', 'year', 'months', 'month', 'weeks', 'week', 'days', 'day',
]);

function resolveExactSubstring(originalPrompt: string, rawNeedle: string): string | null {
  const trimmed = rawNeedle.trim();
  if (trimmed.length < 2) return null;
  if (originalPrompt.includes(trimmed)) return trimmed;

  // Case-insensitive exact match (extracts original casing from prompt)
  const ciMatch = new RegExp(escapeRegExp(trimmed), 'i').exec(originalPrompt);
  if (ciMatch) return ciMatch[0];

  // Punctuation / whitespace normalized match (e.g., "Mrs Verma" -> "Mrs. Verma", "$5000" -> "$5,000")
  const tokens = trimmed.split(/[\s.,;:'"-]+/).filter(Boolean);
  if (tokens.length >= 1 && tokens.length <= 6) {
    const joined = tokens.map(escapeRegExp).join('[\\s.,;:\'"-]*');
    const flexMatch = new RegExp(`(?<!\\w)${joined}(?!\\w)`, 'i').exec(originalPrompt);
    if (flexMatch && flexMatch[0].length <= trimmed.length * 2.2) {
      return flexMatch[0];
    }
  }
  return null;
}

function getCandidatePriority(c: LeakCandidate): number {
  if (c.source === 'custom-watchlist') return 4;
  if (c.source === 'local-regex' && c.confidence === 'high') return 3;
  if (c.source === 'on-device-ai' || c.source === 'cloud-fallback') return 2;
  return 1; // local-regex medium (heuristic cues, unlabeled phone guesses)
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
    const rawTrimmed = c.original.trim();
    if (rawTrimmed.length < 2) continue;
    if (/^\[[A-Z]+_\d+(?:\s*\([^\]]*\))?\]$/.test(rawTrimmed)) continue;

    const resolved = resolveExactSubstring(originalPrompt, rawTrimmed);
    if (!resolved) continue;

    if (
      c.source !== 'custom-watchlist' &&
      GENERIC_TASK_STOPWORDS.has(resolved.toLowerCase())
    ) {
      continue;
    }

    const key = resolved.toLowerCase();
    const existing = uniqueMap.get(key);
    if (!existing) {
      uniqueMap.set(key, { ...c, original: resolved });
    } else {
      const winner = getCandidatePriority(c) > getCandidatePriority(existing) ? c : existing;
      const loser = winner === c ? existing : c;
      const mergedHint = winner.contextHint || loser.contextHint;
      uniqueMap.set(key, {
        ...winner,
        original: resolved,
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
    const startsWord = /^\w/.test(candidate.original);
    const endsWord = /\w$/.test(candidate.original);
    const escaped = escapeRegExp(candidate.original);
    const pattern = new RegExp(
      `${startsWord ? '(?<![A-Za-z0-9_])' : ''}${escaped}${endsWord ? '(?![A-Za-z0-9_])' : ''}`,
      'g'
    );
    if (!pattern.test(maskedPrompt)) return;
    pattern.lastIndex = 0;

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
