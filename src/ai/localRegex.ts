import type { CustomRule } from '../shared/types';
import type { LeakCandidate } from '../shared/masking';

interface RegexPatternDef {
  regex: RegExp;
  category: LeakCandidate['category'];
  reason: string;
}

const LOCAL_PATTERNS: RegexPatternDef[] = [
  {
    // OpenAI / Anthropic / Google / GitHub / Stripe / Slack API keys
    regex: /\b(?:sk-[A-Za-z0-9_-]{16,}|AIza[0-9A-Za-z_-]{20,}|ghp_[A-Za-z0-9]{20,}|xox[baprs]-[A-Za-z0-9-]{10,}|AKIA[0-9A-Z]{16})\b/g,
    category: 'SECRET',
    reason: 'API key or access credential detected locally',
  },
  {
    // Email addresses
    regex: /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g,
    category: 'EMAIL',
    reason: 'Email address detected locally',
  },
  {
    // Currency amounts (Rs. 5000, ₹5,000, $140k, INR 5000, USD 1200, EUR 300)
    regex: /(?:(?:Rs\.?|INR|USD|EUR|GBP)\s*\d[\d,]*(?:\.\d+)?(?:\s*[kKmMbB])?|[₹$€£]\s*\d[\d,]*(?:\.\d+)?(?:\s*[kKmMbB])?)/gi,
    category: 'AMOUNT',
    reason: 'Financial / currency amount detected locally',
  },
  {
    // Phone numbers (international or 10-digit local)
    regex: /(?:\+\d{1,3}[\s-]?)?\(?\d{3}\)?[\s.-]?\d{3}[\s.-]?\d{4}\b/g,
    category: 'PHONE',
    reason: 'Phone number detected locally',
  },
  {
    // Credit card / PAN / SSN-like sensitive IDs
    regex: /\b(?:\d{3}-\d{2}-\d{4}|[A-Z]{5}\d{4}[A-Z]|\d{4}[\s-]\d{4}[\s-]\d{4}[\s-]\d{4})\b/g,
    category: 'SECRET',
    reason: 'Government ID or payment card pattern detected locally',
  },
];

// Common non-sensitive capitalized words that appear mid-sentence (months, days, pronouns, tech words)
const NON_PII_CAPITALIZED = new Set([
  'I', 'Monday', 'Tuesday', 'Wednesday', 'Thursday', 'Friday', 'Saturday', 'Sunday',
  'January', 'February', 'March', 'April', 'May', 'June', 'July', 'August',
  'September', 'October', 'November', 'December', 'English', 'API', 'SQL', 'JSON',
  'HTML', 'CSS', 'PDF', 'AI', 'LLM', 'CEO', 'CTO', 'HR', 'OK', 'Q1', 'Q2', 'Q3', 'Q4',
]);

const ORG_SUFFIX_RE =
  /\b([A-Z][A-Za-z0-9&'-]+(?:\s+[A-Z][A-Za-z0-9&'-]+){0,3}\s+(?:Infotech|Technologies|Solutions|Systems|Labs|Corp|Inc|LLC|Ltd|Pvt|Bank|Group|Studio|Ventures))\b/g;

const PERSON_CUE_RE =
  /\b(?:to|from|with|by|dear|hi|hello|mr\.?|ms\.?|mrs\.?|dr\.?|manager|boss|client|colleague)\s+([A-Z][a-z]{2,}(?:\s+[A-Z][a-z]{2,})?)\b/g;

const ORG_CUE_RE =
  /\b(?:at|from|with|for)\s+([A-Z][A-Za-z0-9]{2,}(?:tech|soft|corp|labs|works|ai|cloud|health|pay|fin|bank))\b/gi;

/**
 * Deterministic 0ms local scanner that catches structured PII, financial figures,
 * API keys, contextual name/org cues, and user-defined custom watchlist keywords 100% offline.
 */
export function runLocalRegexAndWatchlist(
  text: string,
  customRules: CustomRule[] = []
): LeakCandidate[] {
  const candidates: LeakCandidate[] = [];

  for (const def of LOCAL_PATTERNS) {
    const matches = text.match(def.regex);
    if (!matches) continue;
    for (const match of matches) {
      candidates.push({
        original: match,
        category: def.category,
        reason: def.reason,
        source: 'local-regex',
        confidence: 'high',
      });
    }
  }

  for (const match of text.matchAll(ORG_SUFFIX_RE)) {
    const val = match[1]?.trim();
    if (val && !NON_PII_CAPITALIZED.has(val)) {
      candidates.push({
        original: val,
        category: 'ORG',
        reason: 'Organization name detected locally',
        source: 'local-regex',
        confidence: 'medium',
      });
    }
  }

  for (const match of text.matchAll(ORG_CUE_RE)) {
    const val = match[1]?.trim();
    if (val && !NON_PII_CAPITALIZED.has(val)) {
      candidates.push({
        original: val,
        category: 'ORG',
        reason: 'Company / organization reference detected locally',
        source: 'local-regex',
        confidence: 'medium',
      });
    }
  }

  for (const match of text.matchAll(PERSON_CUE_RE)) {
    const val = match[1]?.trim();
    if (val && !NON_PII_CAPITALIZED.has(val)) {
      candidates.push({
        original: val,
        category: 'PERSON',
        reason: 'Person name detected locally',
        source: 'local-regex',
        confidence: 'medium',
      });
    }
  }

  for (const rule of customRules) {
    const kw = rule.keyword.trim();
    if (!kw) continue;
    const escaped = kw.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    const ruleRegex = new RegExp(`\\b${escaped}\\b`, 'gi');
    const matches = text.match(ruleRegex);
    if (!matches) continue;
    for (const match of matches) {
      candidates.push({
        original: match,
        category: rule.category,
        reason: `Matched your custom watchlist rule ("${kw}")`,
        source: 'custom-watchlist',
        confidence: 'high',
      });
    }
  }

  return candidates;
}
