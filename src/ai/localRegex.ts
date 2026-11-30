import type { CustomRule } from '../shared/types';
import type { LeakCandidate } from '../shared/masking';

interface RegexPatternDef {
  regex: RegExp;
  category: LeakCandidate['category'];
  reason: string;
  buildHint?: (match: string) => string;
}

function summarizeAmountBucket(raw: string): string {
  const digits = Number(raw.replace(/[^0-9.]/g, ''));
  if (!Number.isFinite(digits) || digits <= 0) return 'monetary figure';
  const hasK = /k\b/i.test(raw);
  const val = hasK ? digits * 1000 : digits;
  const currency = /\$|USD/i.test(raw)
    ? 'USD'
    : /€|EUR/i.test(raw)
      ? 'EUR'
      : 'INR';

  // Tight, useful band without exposing exact figure
  if (val < 1_000) return `~hundreds ${currency}`;
  if (val >= 1_000_000_000) {
    const b = (val / 1_000_000_000).toFixed(1);
    return `~${b}B ${currency} range`;
  }
  if (val >= 1_000_000) {
    const m = (val / 1_000_000).toFixed(1);
    return `~${m}M ${currency} range`;
  }
  const low = Math.max(1, Math.floor((val * 0.85) / 1000));
  const high = Math.max(low + 1, Math.ceil((val * 1.15) / 1000));
  return `~${low}k-${high}k ${currency} range`;
}

const LOCAL_PATTERNS: RegexPatternDef[] = [
  {
    regex: /\b(?:sk-[A-Za-z0-9_-]{12,}|AIza[0-9A-Za-z_-]{20,}|ghp_[A-Za-z0-9]{20,}|xox[baprs]-[A-Za-z0-9-]{10,}|AKIA[0-9A-Z]{16})\b/g,
    category: 'SECRET',
    reason: 'API key or access credential detected locally',
    buildHint: () => 'API credential token',
  },
  {
    regex: /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g,
    category: 'EMAIL',
    reason: 'Email address detected locally',
    buildHint: () => 'work/personal email',
  },
  {
    regex: /(?:(?:Rs\.?|INR|USD|EUR|GBP)\s*\d[\d,]*(?:\.\d+)?(?:\s*[kKmMbB])?|[₹$€£]\s*\d[\d,]*(?:\.\d+)?(?:\s*[kKmMbB])?)/gi,
    category: 'AMOUNT',
    reason: 'Financial / currency amount detected locally',
    buildHint: summarizeAmountBucket,
  },
  {
    regex: /(?<![A-Za-z0-9])(?:\+\d{1,3}[\s-]?)?\(?\d{3}\)?[\s.-]?\d{3}[\s.-]?\d{4}(?![A-Za-z0-9])/g,
    category: 'PHONE',
    reason: 'Phone number detected locally',
    buildHint: () => 'phone contact',
  },
  {
    regex: /\b(?:\d{3}-\d{2}-\d{4}|[A-Z]{5}\d{4}[A-Z]|\d{4}[\s-]\d{4}[\s-]\d{4}[\s-]\d{4})\b/g,
    category: 'SECRET',
    reason: 'Government ID or payment card pattern detected locally',
    buildHint: () => 'sensitive ID number',
  },
];

const NON_PII_CAPITALIZED = new Set([
  'I', 'A', 'An', 'The', 'This', 'That', 'These', 'Those', 'Here', 'There', 'When',
  'Where', 'Why', 'How', 'What', 'Which', 'Who', 'Please', 'Write', 'Draft', 'Debug',
  'Compare', 'Explain', 'Create', 'Make', 'Help', 'Check', 'Tell', 'Give', 'Send',
  'Monday', 'Tuesday', 'Wednesday', 'Thursday', 'Friday', 'Saturday', 'Sunday',
  'January', 'February', 'March', 'April', 'May', 'June', 'July', 'August',
  'September', 'October', 'November', 'December', 'English', 'India', 'Indian',
  'API', 'SQL', 'JSON', 'HTML', 'CSS', 'PDF', 'AI', 'LLM', 'CEO', 'CTO', 'HR', 'QA',
  'OK', 'Q1', 'Q2', 'Q3', 'Q4', 'Node', 'React', 'Stripe', 'Chrome', 'Firebase',
  'ChatGPT', 'Gemini', 'Claude', 'Subject', 'Follow', 'Weekly', 'Monthly', 'Annual',
]);

const ORG_SUFFIX_RE =
  /\b([A-Z][A-Za-z0-9&'-]+(?:[ \t]+[A-Z][A-Za-z0-9&'-]+){0,3}[ \t]+(?:Infotech|Technologies|Solutions|Systems|Labs|Corp|Inc|LLC|Ltd|Pvt|Bank|Group|Studio|Ventures))\b/g;

const WORKS_AT_ORG_RE =
  /\b(?:[Ww]orks?[ \t]+(?:at|in|for)|[Ee]mployed[ \t]+(?:at|by)|[Jj]oined|[Cc]ompany[ \t]+is)[ \t]+([A-Z][A-Za-z0-9&'.-]*(?:[ \t]+[A-Z][A-Za-z0-9&'.-]*){0,2})\b/g;

const PERSON_CUE_RE =
  /\b(?:[Tt]o|[Ff]rom|[Ww]ith|[Bb]y|[Dd]ear|[Hh]i|[Hh]ello|[Mm]r\.?|[Mm]s\.?|[Mm]rs\.?|[Dd]r\.?|[Mm]anager|[Bb]oss|[Cc]lient|[Cc]olleague)[ \t]+([A-Z][a-z]{2,}(?:[ \t]+[A-Z][a-z]{2,})?)\b/g;

const SUBJECT_PERSON_RE =
  /(?:^|[.!?]\s+)([A-Z][a-z]{2,}(?:[ \t]+[A-Z][a-z]{2,})?)[ \t]+(?:works|worked|lives|lived|earns|earned|makes|made|joined|left|manages|leads|asked|sent|paid|is|was|has)\b/g;

const LOCATION_CUE_RE =
  /\b(?:[Ii]n|[Ff]rom|[Aa]t|[Nn]ear)[ \t]+([A-Z][a-z]{3,}(?:[ \t]+[A-Z][a-z]{3,})?)\b/g;

const ORG_CUE_RE =
  /\b(?:at|in|from|with|for)[ \t]+([A-Z][A-Za-z0-9]{2,}(?:[Tt]ech|[Ss]oft|[Cc]orp|[Ll]abs|[Ww]orks|AI|[Cc]loud|[Hh]ealth|[Pp]ay|[Ff]in|[Bb]ank))\b/g;

const LABELED_SECRET_RE =
  /\b(?:api[\s_-]?key|secret[\s_-]?key|access[\s_-]?key|private[\s_-]?key|auth[\s_-]?token|bearer[\s_-]?token|secret|token|password|passcode|passwd|pwd|pin|otp|cvv|credential)\b[ \t]*(?:is|of|:|=|-|–)[ \t]*([A-Za-z0-9_./+=-]{5,})/gi;

const MIXED_SECRET_RE =
  /(?<![A-Za-z0-9])(?=[A-Za-z0-9_-]{12,}\b)(?=[A-Za-z0-9_-]*[A-Za-z]{3,})(?=[A-Za-z0-9_-]*\d{3,})[A-Za-z0-9_-]{12,}(?![A-Za-z0-9])/g;

const SALARY_AMOUNT_RE =
  /\b(?:[Ss]alary|[Pp]ay|CTC|ctc|[Ss]tipend|[Ww]age|[Cc]ompensation|[Bb]udget|[Ii]nvoice|[Ff]ee|[Pp]rice|[Bb]onus|[Rr]ent|[Mm]aking|[Ee]arns?|[Ii]ncome|[Ww]orth)\b[ \t]*(?:is|of|around|about|:|=|-|–)?[ \t]*(\d[\d,]*(?:\.\d+)?(?:[ \t]*[kKmMbB])?)\b/g;

const LABELED_ORG_RE =
  /\b(?:[Cc]ompany|[Oo]rg|[Oo]rganization|[Ee]mployer|[Cc]lient|[Ff]irm|[Bb]rand|[Ss]tartup|[Vv]endor)\b[ \t]*(?:is|:|=|-|–)[ \t]*([A-Z][A-Za-z0-9&'.-]*(?:[ \t]+[A-Z][A-Za-z0-9&'.-]*){0,2})\b/g;

const LABELED_PERSON_RE =
  /\b(?:[Nn]ame|[Pp]erson|[Ee]mployee|[Cc]andidate|[Mm]anager|[Bb]oss|[Cc]ontact)\b[ \t]*(?:is|:|=|-|–)[ \t]*([A-Z][a-z]{2,}(?:[ \t]+[A-Z][a-z]{2,})?)\b/g;

const LABELED_LOCATION_RE =
  /\b(?:[Cc]ity|[Ll]ocation|[Aa]ddress|[Oo]ffice|[Bb]ranch)\b[ \t]*(?:is|:|=|-|–)[ \t]*([A-Z][a-z]{2,}(?:[ \t]+[A-Z][a-z]{2,})?)\b/g;

const MEDICAL_ROOM_RE =
  /\b(?:bed|ward|room|icu|cabin|patient(?:\s+id)?)[ \t]*(?:#|no\.?|number|:|-)?[ \t]*[A-Z0-9-]*\d+[A-Z0-9-]*\b/gi;

const MEDICAL_TERMS_RE =
  /\b(?:insulin|metformin|chemotherapy|radiotherapy|dialysis|biopsy|diabetes|diabetic|hypertension|asthma|cancer|tumor|tumour|lymphoma|leukemia|hiv|hepatitis|tuberculosis|depression|bipolar|schizophrenia|pregnancy|pregnant|miscarriage|cardiac|arrhythmia|angioplasty|stent|antidepressant|ibuprofen|paracetamol|amoxicillin|prescription|diagnosed(?:\s+with)?)\b/gi;

/**
 * Deterministic 0ms local scanner that catches structured PII, financial figures,
 * bare salary amounts, API keys, contextual name/org/location cues, and watchlist rules.
 */
export function runLocalRegexAndWatchlist(
  text: string,
  customRules: CustomRule[] = []
): LeakCandidate[] {
  const candidates: LeakCandidate[] = [];
  const claimedNonPhone = new Set<string>();

  // Run labeled API keys / tokens / passwords FIRST so trailing digits are never misread as PHONE
  for (const match of text.matchAll(LABELED_SECRET_RE)) {
    const val = match[1]?.trim();
    if (val) {
      claimedNonPhone.add(val);
      candidates.push({
        original: val,
        category: 'SECRET',
        reason: 'API key, token, or credential label detected locally',
        contextHint: 'API credential token',
        source: 'local-regex',
        confidence: 'high',
      });
    }
  }

  for (const match of text.matchAll(MIXED_SECRET_RE)) {
    const val = match[0]?.trim();
    if (val) {
      claimedNonPhone.add(val);
      candidates.push({
        original: val,
        category: 'SECRET',
        reason: 'Alphanumeric key or secret identifier detected locally',
        contextHint: 'secret identifier',
        source: 'local-regex',
        confidence: 'high',
      });
    }
  }

  // Run salary/payment detection before PHONE so "salary -1000000000" is never misclassified as PHONE
  for (const match of text.matchAll(SALARY_AMOUNT_RE)) {
    const val = match[1]?.trim();
    if (val) {
      claimedNonPhone.add(val);
      candidates.push({
        original: val,
        category: 'AMOUNT',
        reason: 'Salary or payment figure detected locally',
        contextHint: summarizeAmountBucket(val),
        source: 'local-regex',
        confidence: 'high',
      });
    }
  }

  for (const def of LOCAL_PATTERNS) {
    const matches = text.match(def.regex);
    if (!matches) continue;
    for (const match of matches) {
      if (def.category === 'PHONE') {
        const cleanDigits = match.replace(/\D/g, '');
        const alreadyClaimed =
          claimedNonPhone.has(match.trim()) ||
          claimedNonPhone.has(cleanDigits) ||
          Array.from(claimedNonPhone).some((v) => v.includes(match.trim()));
        if (alreadyClaimed) continue;
        // Skip obvious round powers of 10 like 1000000000 unless formatted with + or separators
        if (/^10{8,}$/.test(match.trim())) {
          continue;
        }
      }
      if (def.category === 'AMOUNT' || def.category === 'SECRET') {
        claimedNonPhone.add(match.trim());
      }
      candidates.push({
        original: match,
        category: def.category,
        reason: def.reason,
        contextHint: def.buildHint ? def.buildHint(match) : undefined,
        source: 'local-regex',
        confidence: 'high',
      });
    }
  }

  for (const match of text.matchAll(LABELED_ORG_RE)) {
    const val = match[1]?.trim();
    if (val && !NON_PII_CAPITALIZED.has(val)) {
      candidates.push({
        original: val,
        category: 'ORG',
        reason: 'Company / organization label detected locally',
        contextHint: 'company / employer',
        source: 'local-regex',
        confidence: 'high',
      });
    }
  }

  for (const match of text.matchAll(LABELED_PERSON_RE)) {
    const val = match[1]?.trim();
    if (val && !NON_PII_CAPITALIZED.has(val)) {
      candidates.push({
        original: val,
        category: 'PERSON',
        reason: 'Person name label detected locally',
        contextHint: 'individual contact',
        source: 'local-regex',
        confidence: 'high',
      });
    }
  }

  for (const match of text.matchAll(MEDICAL_ROOM_RE)) {
    const val = match[0]?.trim();
    if (val) {
      claimedNonPhone.add(val);
      candidates.push({
        original: val,
        category: 'LOCATION',
        reason: 'Patient room, bed, or ward identifier detected locally',
        contextHint: 'hospital unit',
        source: 'local-regex',
        confidence: 'high',
      });
    }
  }

  for (const match of text.matchAll(MEDICAL_TERMS_RE)) {
    const val = match[0]?.trim();
    if (val) {
      candidates.push({
        original: val,
        category: 'SECRET',
        reason: 'Protected medical / health information (PHI) detected locally',
        contextHint: 'medical treatment/condition',
        source: 'local-regex',
        confidence: 'high',
      });
    }
  }

  for (const match of text.matchAll(LABELED_LOCATION_RE)) {
    const val = match[1]?.trim();
    if (val && !NON_PII_CAPITALIZED.has(val)) {
      candidates.push({
        original: val,
        category: 'LOCATION',
        reason: 'Location label detected locally',
        contextHint: 'city/region',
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
        contextHint: 'IT / corporate firm',
        source: 'local-regex',
        confidence: 'medium',
      });
    }
  }

  for (const match of text.matchAll(WORKS_AT_ORG_RE)) {
    const val = match[1]?.trim();
    if (val && !NON_PII_CAPITALIZED.has(val)) {
      candidates.push({
        original: val,
        category: 'ORG',
        reason: 'Employer / company detected locally',
        contextHint: 'company / employer',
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
        contextHint: 'tech company',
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
        contextHint: 'individual contact',
        source: 'local-regex',
        confidence: 'medium',
      });
    }
  }

  for (const match of text.matchAll(SUBJECT_PERSON_RE)) {
    const val = match[1]?.trim();
    if (val && !NON_PII_CAPITALIZED.has(val)) {
      candidates.push({
        original: val,
        category: 'PERSON',
        reason: 'Person name detected locally',
        contextHint: 'employee/client',
        source: 'local-regex',
        confidence: 'medium',
      });
    }
  }

  for (const match of text.matchAll(LOCATION_CUE_RE)) {
    const val = match[1]?.trim();
    if (
      val &&
      !NON_PII_CAPITALIZED.has(val) &&
      !/(?:tech|soft|corp|labs|works|bank|solutions|systems)$/i.test(val)
    ) {
      candidates.push({
        original: val,
        category: 'LOCATION',
        reason: 'Location / city detected locally',
        contextHint: 'Tier-1 tech hub',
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
        contextHint: `internal ${rule.category.toLowerCase()}`,
        source: 'custom-watchlist',
        confidence: 'high',
      });
    }
  }

  return candidates;
}
