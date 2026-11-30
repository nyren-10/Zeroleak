import type { CustomRule } from '../shared/types';
import type { LeakCandidate } from '../shared/masking';

interface RegexPatternDef {
  regex: RegExp;
  category: LeakCandidate['category'];
  reason: string;
  confidence?: LeakCandidate['confidence'];
  buildHint?: (match: string) => string;
}

function summarizeAmountBucket(raw: string): string {
  const digits = Number(raw.replace(/[^0-9.]/g, ''));
  if (!Number.isFinite(digits) || digits <= 0) return 'monetary figure';
  const lower = raw.toLowerCase();
  const val = lower.includes('cr')
    ? digits * 10_000_000
    : lower.includes('lakh') || lower.includes('lpa')
      ? digits * 100_000
      : /\bb\b|billion/i.test(raw)
        ? digits * 1_000_000_000
        : /\bm\b|million/i.test(raw)
          ? digits * 1_000_000
          : /\bk\b/i.test(raw)
            ? digits * 1_000
            : digits;
  const currency = /\$|USD/i.test(raw)
    ? 'USD'
    : /€|EUR/i.test(raw)
      ? 'EUR'
      : /£|GBP/i.test(raw)
        ? 'GBP'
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
    regex: /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|$)/g,
    category: 'SECRET',
    reason: 'Private cryptographic key block detected locally',
    confidence: 'high',
    buildHint: () => 'private key block',
  },
  {
    regex: /\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|rediss|amqp|https?):\/\/[^\s:@/]+:[^\s@/]+@[^\s]+/gi,
    category: 'SECRET',
    reason: 'Connection string with embedded credentials detected locally',
    confidence: 'high',
    buildHint: () => 'database / auth URI',
  },
  {
    regex: /\b(?:sk-[A-Za-z0-9_-]{12,}|pk_(?:live|test)_[A-Za-z0-9]{12,}|rk_(?:live|test)_[A-Za-z0-9]{12,}|AIza[0-9A-Za-z_-]{20,}|ghp_[A-Za-z0-9]{20,}|gho_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|glpat-[A-Za-z0-9_-]{16,}|xox[baprs]-[A-Za-z0-9-]{10,}|(?:AKIA|ASIA)[0-9A-Z]{16}|npm_[A-Za-z0-9]{20,}|hf_[A-Za-z0-9]{20,}|SG\.[A-Za-z0-9_-]{16,}|eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,})\b/g,
    category: 'SECRET',
    reason: 'API key, JWT, or access token detected locally',
    confidence: 'high',
    buildHint: () => 'API credential token',
  },
  {
    regex: /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g,
    category: 'EMAIL',
    reason: 'Email address detected locally',
    confidence: 'high',
    buildHint: () => 'work/personal email',
  },
  {
    regex: /\b[A-Za-z0-9._-]+@(?:ok[a-z]+|icici|hdfc|sbi|axis|kotak|ybl|ibl|axl|paytm|apl|upi|pingpay|fampay|freecharge)\b/gi,
    category: 'SECRET',
    reason: 'UPI payment handle detected locally',
    confidence: 'high',
    buildHint: () => 'payment handle',
  },
  {
    regex: /(?:(?:Rs\.?|INR|USD|EUR|GBP|AUD|CAD|SGD|AED)\s*\d[\d,]*(?:\.\d+)?(?:\s*(?:crore|cr|lakhs?|lpa|[kmb]))?|[₹$€£¥]\s*\d[\d,]*(?:\.\d+)?(?:\s*(?:crore|cr|lakhs?|lpa|[kmb]))?|\b\d[\d,]*(?:\.\d+)?\s*(?:LPA|Crore|Cr|Lakhs?|rupaye|rupees|bucks)\b)/gi,
    category: 'AMOUNT',
    reason: 'Financial / currency amount detected locally',
    confidence: 'high',
    buildHint: summarizeAmountBucket,
  },
  {
    regex: /(?<![A-Za-z0-9])(?:\+\d{1,3}[\s-]?)?\(?\d{3}\)?[\s.-]?\d{3}[\s.-]?\d{4}(?![A-Za-z0-9])/g,
    category: 'PHONE',
    reason: 'Phone number detected locally',
    confidence: 'medium',
    buildHint: () => 'phone contact',
  },
  {
    regex: /\b(?:\d{3}-\d{2}-\d{4}|[A-Z]{5}\d{4}[A-Z]|\d{4}[\s-]\d{4}[\s-]\d{4}|\d{4}[\s-]\d{4}[\s-]\d{4}[\s-]\d{4})\b/g,
    category: 'SECRET',
    reason: 'Government ID or payment card pattern detected locally',
    confidence: 'high',
    buildHint: () => 'sensitive ID number',
  },
  {
    regex: /\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3})\b/g,
    category: 'SECRET',
    reason: 'Internal/private network IP address detected locally',
    confidence: 'high',
    buildHint: () => 'internal network IP',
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
  'Patient', 'Doctor', 'Hospital', 'Clinic', 'Note', 'Summary', 'Confidential',
  'Hinglish', 'Hindi', 'Tamil', 'Telugu', 'Marathi', 'Bengali', 'Kannada', 'Gujarati', 'Punjabi',
  'Spanish', 'French', 'German', 'Japanese', 'Mandarin', 'Python', 'Java', 'TypeScript', 'JavaScript',
  'Excel', 'Prod', 'Staging', 'Expect', 'Format', 'Formats',
]);

const ORG_SUFFIX_RE =
  /\b([A-Z][A-Za-z0-9&'-]+(?:[ \t]+[A-Z][A-Za-z0-9&'-]+){0,3}[ \t]+(?:Infotech|Technologies|Solutions|Systems|Labs|Corp|Inc|LLC|Ltd|Pvt|Bank|Group|Studio|Ventures|Hospital|Clinic|Medical Center|University|College|Holdings|Enterprises|Services|Industries|Consulting|Partners|Pharma))\b/g;

const WORKS_AT_ORG_RE =
  /\b(?:[Ww]orks?[ \t]+(?:at|in|for)|[Ee]mployed[ \t]+(?:at|by)|[Jj]oined|[Cc]ompany[ \t]+is)[ \t]+([A-Z][A-Za-z0-9&'.-]*(?:[ \t]+[A-Z][A-Za-z0-9&'.-]*){0,2})\b/g;

const PERSON_CUE_RE =
  /\b(?:[Tt]o|[Ff]rom|[Ww]ith|[Bb]y|[Dd]ear|[Hh]i|[Hh]ello|[Mm]r\.?|[Mm]s\.?|[Mm]rs\.?|[Dd]r\.?|[Pp]atient|[Cc]ustomer|[Ee]mployee|[Ss]tudent|[Mm]anager|[Bb]oss|[Cc]lient|[Cc]olleague)[ \t]+([A-Z][a-z]{2,}(?:[ \t]+[A-Z][a-z]{2,})?)\b/g;

const SUBJECT_PERSON_RE =
  /(?:^|[.!?]\s+)([A-Z][a-z]{2,}(?:[ \t]+[A-Z][a-z]{2,})?)[ \t]+(?:works|worked|lives|lived|earns|earned|makes|made|joined|left|manages|leads|asked|sent|paid|is|was|has)\b/g;

const LOCATION_CUE_RE =
  /\b(?:[Ii]n|[Ff]rom|[Aa]t|[Nn]ear)[ \t]+([A-Z][a-z]{3,}(?:[ \t]+[A-Z][a-z]{3,})?)\b/g;

const ORG_CUE_RE =
  /\b(?:at|in|from|with|for)[ \t]+([A-Z][A-Za-z0-9]{2,}(?:[Tt]ech|[Ss]oft|[Cc]orp|[Ll]abs|[Ww]orks|AI|[Cc]loud|[Hh]ealth|[Pp]ay|[Ff]in|[Bb]ank))\b/g;

const ENV_SECRET_RE =
  /\b[A-Z][A-Z0-9_]{1,}(?:KEY|SECRET|TOKEN|PASS(?:WORD)?|PWD|AUTH|CRED(?:ENTIAL)?|URI|DSN|CONN|PRIVATE|SIGNING|WEBHOOK|SALT)\b[ \t]*=[ \t]*['"]?([^\s'"]{5,})['"]?/g;

const LABELED_SECRET_RE =
  /\b(?:api[\s_-]?key|secret[\s_-]?key|access[\s_-]?key|private[\s_-]?key|auth[\s_-]?token|bearer[\s_-]?token|refresh[\s_-]?token|client[\s_-]?secret|webhook[\s_-]?secret|license[\s_-]?key|seed[\s_-]?phrase|recovery[\s_-]?phrase|secret|token|password|passcode|passwd|pwd|pin|otp|cvv|credential)\b[ \t]*(?:is|of|:|=|-|–)[ \t]*([A-Za-z0-9_./+=~!*@#$%^&()-]{5,})/gi;

const LABELED_UPI_RE =
  /\b(?:upi|vpa)(?:[ \t]+id)?\b[ \t]*(?:is|:|=|-|–)?[ \t]*([A-Za-z0-9._-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*)\b/gi;

const LABELED_ID_RE =
  /\b(?:ssn|aadhaar|aadhar|pan|passport|driver'?s?[ \t]+license|patient[ \t]+id|mrn|uhid|emp(?:loyee)?[ \t]+id|student[ \t]+id|account(?:[ \t]+no\.?|[ \t]+number)?|ifsc|iban|swift|routing(?:[ \t]+no\.?|[ \t]+number)?|gstin|tin|ein)\b[ \t]*(?:is|no\.?|number|#|:|=|-|–)?[ \t]*(\d{4}(?:[ \t-]\d{4}){1,3}|[A-Z0-9][A-Z0-9-]{3,})\b/gi;

const LABELED_DOB_RE =
  /\b(?:dob|date[ \t]+of[ \t]+birth|born[ \t]+on)\b[ \t]*(?:is|:|=|-|–)?[ \t]*(\d{1,2}[\/.-]\d{1,2}[\/.-]\d{2,4}|[A-Z][a-z]+[ \t]+\d{1,2},?[ \t]+\d{4}|\d{1,2}[ \t]+[A-Z][a-z]+[ \t]+\d{4})\b/gi;

const MIXED_SECRET_RE =
  /(?<![A-Za-z0-9])(?=[A-Za-z0-9_-]{12,}\b)(?=[A-Za-z0-9_-]*[A-Za-z]{3,})(?=[A-Za-z0-9_-]*\d{3,})[A-Za-z0-9_-]{12,}(?![A-Za-z0-9])/g;

const SALARY_AMOUNT_RE =
  /\b(?:[Ss]alary|[Pp]ay|CTC|ctc|[Ss]tipend|[Ww]age|[Cc]ompensation|[Bb]udget|[Rr]evenue|[Pp]rofit|[Ll]oss|[Vv]aluation|[Ff]unding|ARR|MRR|[Ii]nvoice|[Ff]ee|[Pp]rice|[Bb]onus|[Rr]ent|[Dd]ebt|[Ll]oan|[Mm]ortgage|[Tt]ax|[Mm]aking|[Ee]arns?|[Ii]ncome|[Ww]orth)\b[ \t]*(?:is|of|was|around|about|:|=|-|–)?[ \t]*(\d[\d,]*(?:\.\d+)?(?:[ \t]*(?:LPA|Crore|Cr|Lakhs?|[kKmMbB]))?)\b/g;

const LABELED_ORG_RE =
  /\b(?:[Cc]ompany|[Oo]rg|[Oo]rganization|[Ee]mployer|[Cc]lient|[Ff]irm|[Bb]rand|[Ss]tartup|[Vv]endor|[Hh]ospital|[Cc]linic)\b[ \t]*(?:is|:|=|-|–)[ \t]*([A-Z][A-Za-z0-9&'.-]*(?:[ \t]+[A-Z][A-Za-z0-9&'.-]*){0,2})\b/g;

const LABELED_PERSON_RE =
  /\b(?:[Nn]ame|[Pp]erson|[Pp]atient|[Ee]mployee|[Cc]andidate|[Ss]tudent|[Dd]octor|[Mm]anager|[Bb]oss|[Cc]ontact)\b[ \t]*(?:is|:|=|-|–)[ \t]*([A-Z][a-z]{2,}(?:[ \t]+[A-Z][a-z]{2,})?)\b/g;

const LABELED_LOCATION_RE =
  /\b(?:[Cc]ity|[Ll]ocation|[Aa]ddress|[Oo]ffice|[Bb]ranch)\b[ \t]*(?:is|:|=|-|–)[ \t]*([A-Z][a-z]{2,}(?:[ \t]+[A-Z][a-z]{2,})?)\b/g;

const MEDICAL_ROOM_RE =
  /\b(?:bed|ward|room|icu|cabin|patient(?:\s+id)?)[ \t]*(?:#|no\.?|number|:|-)?[ \t]*[A-Z0-9-]*\d+[A-Z0-9-]*\b/gi;

const MEDICATION_DOSE_RE =
  /\b([A-Za-z][A-Za-z0-9-]{3,}[ \t]+\d+(?:\.\d+)?[ \t]*(?:mg|mcg|ug|g|ml|mL|IU|units?))\b/g;

const MEDICAL_CUE_RE =
  /\b(?:diagnosed[ \t]+with|suffering[ \t]+from|history[ \t]+of|prescribed|tested[ \t]+positive[ \t]+for|allergic[ \t]+to)[ \t]+([A-Za-z][A-Za-z0-9 -]{2,32}?)(?=[.,;!?]|\s+(?:for|since|and|in|at|with|because|due)\b|$)/gi;

const LAB_VALUE_RE =
  /\b(?:HbA1c|A1C|blood[ \t]+pressure|blood[ \t]+sugar|fasting[ \t]+glucose|cholesterol|creatinine|TSH|platelet[ \t]+count)\b(?:[ \t]*(?:is|of|at|:|=|-)?[ \t]*\d[\d./%]*[ \t]*(?:mg\/dL|mmol\/L|%|mmHg)?)?/gi;

const MEDICAL_TERMS_RE =
  /\b(?:insulin|metformin|chemotherapy|radiotherapy|dialysis|biopsy|diabetes|diabetic|hypertension|asthma|cancer|tumor|tumour|lymphoma|leukemia|hiv|hepatitis|tuberculosis|depression|bipolar|schizophrenia|pregnancy|pregnant|miscarriage|cardiac|arrhythmia|angioplasty|stent|antidepressant|ibuprofen|paracetamol|amoxicillin|prescription)\b/gi;

const PHONE_CONTEXT_RE = /\b(?:phone|mobile|cell|tel|call|whatsapp|contact|number|ph)\b/i;

/**
 * Deterministic 0ms local scanner that catches structured PII, financial figures,
 * credentials, clinical/medical cues, contextual name/org/location cues, and watchlist rules.
 */
export function runLocalRegexAndWatchlist(
  text: string,
  customRules: CustomRule[] = []
): LeakCandidate[] {
  const candidates: LeakCandidate[] = [];
  const claimedNonPhone = new Set<string>();

  const pushMatch = (
    raw: string | undefined,
    category: LeakCandidate['category'],
    reason: string,
    contextHint: string | undefined,
    confidence: LeakCandidate['confidence'],
    options?: { skipNonPii?: boolean; claimNonPhone?: boolean }
  ) => {
    const val = raw?.trim();
    if (!val || val.length < 2) return;
    if (options?.skipNonPii && NON_PII_CAPITALIZED.has(val)) return;
    if (options?.claimNonPhone) claimedNonPhone.add(val);
    candidates.push({
      original: val,
      category,
      reason,
      contextHint,
      source: 'local-regex',
      confidence,
    });
  };

  // Run credentials, IDs, and salaries BEFORE PHONE so trailing digits are never misread as PHONE
  for (const m of text.matchAll(ENV_SECRET_RE)) {
    pushMatch(m[1], 'SECRET', 'Environment secret or credential value detected locally', 'env secret value', 'high', { claimNonPhone: true });
  }
  for (const m of text.matchAll(LABELED_SECRET_RE)) {
    pushMatch(m[1], 'SECRET', 'API key, token, or credential label detected locally', 'API credential token', 'high', { claimNonPhone: true });
  }
  for (const m of text.matchAll(LABELED_UPI_RE)) {
    pushMatch(m[1], 'SECRET', 'UPI / VPA payment handle detected locally', 'payment handle', 'high', { claimNonPhone: true });
  }
  for (const m of text.matchAll(LABELED_ID_RE)) {
    pushMatch(m[1], 'SECRET', 'Government, bank, patient, or account ID detected locally', 'sensitive ID', 'high', { claimNonPhone: true });
  }
  for (const m of text.matchAll(LABELED_DOB_RE)) {
    pushMatch(m[1], 'SECRET', 'Date of birth detected locally', 'date of birth', 'high', { claimNonPhone: true });
  }
  for (const m of text.matchAll(MIXED_SECRET_RE)) {
    pushMatch(m[0], 'SECRET', 'Alphanumeric key or secret identifier detected locally', 'secret identifier', 'high', { claimNonPhone: true });
  }
  for (const m of text.matchAll(SALARY_AMOUNT_RE)) {
    const val = m[1]?.trim();
    if (val) {
      pushMatch(val, 'AMOUNT', 'Financial or salary figure detected locally', summarizeAmountBucket(val), 'high', { claimNonPhone: true });
    }
  }

  for (const def of LOCAL_PATTERNS) {
    const matches = text.match(def.regex);
    if (!matches) continue;
    for (const match of matches) {
      let confidence: LeakCandidate['confidence'] = def.confidence || 'high';
      if (def.category === 'PHONE') {
        const cleanDigits = match.replace(/\D/g, '');
        const alreadyClaimed =
          claimedNonPhone.has(match.trim()) ||
          claimedNonPhone.has(cleanDigits) ||
          Array.from(claimedNonPhone).some((v) => v.includes(match.trim()));
        if (alreadyClaimed) continue;
        // Skip obvious round powers of 10 like 1000000000 unless formatted with + or separators
        if (/^10{8,}$/.test(match.trim())) continue;
        const hasPhoneFormatting = /[+\-().\s]/.test(match.trim()) || PHONE_CONTEXT_RE.test(text);
        confidence = hasPhoneFormatting ? 'high' : 'medium';
      }
      pushMatch(
        match,
        def.category,
        def.reason,
        def.buildHint ? def.buildHint(match) : undefined,
        confidence,
        { claimNonPhone: def.category === 'AMOUNT' || def.category === 'SECRET' }
      );
    }
  }

  for (const m of text.matchAll(LABELED_ORG_RE)) {
    pushMatch(m[1], 'ORG', 'Company / organization label detected locally', 'company / employer', 'high', { skipNonPii: true });
  }
  for (const m of text.matchAll(LABELED_PERSON_RE)) {
    pushMatch(m[1], 'PERSON', 'Person name label detected locally', 'individual contact', 'high', { skipNonPii: true });
  }
  for (const m of text.matchAll(MEDICAL_ROOM_RE)) {
    pushMatch(m[0], 'LOCATION', 'Patient room, bed, or ward identifier detected locally', 'hospital unit', 'high', { claimNonPhone: true });
  }
  for (const m of text.matchAll(MEDICATION_DOSE_RE)) {
    pushMatch(m[1], 'SECRET', 'Prescription medication & dosage (PHI) detected locally', 'medication & dosage', 'high', { claimNonPhone: true });
  }
  for (const m of text.matchAll(MEDICAL_CUE_RE)) {
    pushMatch(m[1], 'SECRET', 'Clinical / medical health detail (PHI) detected locally', 'medical condition/treatment', 'high');
  }
  for (const m of text.matchAll(LAB_VALUE_RE)) {
    pushMatch(m[0], 'SECRET', 'Medical lab or clinical metric (PHI) detected locally', 'clinical metric', 'high', { claimNonPhone: true });
  }
  for (const m of text.matchAll(MEDICAL_TERMS_RE)) {
    pushMatch(m[0], 'SECRET', 'Protected medical / health information (PHI) detected locally', 'medical treatment/condition', 'high');
  }
  for (const m of text.matchAll(LABELED_LOCATION_RE)) {
    pushMatch(m[1], 'LOCATION', 'Location label detected locally', 'city/region', 'high', { skipNonPii: true });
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
