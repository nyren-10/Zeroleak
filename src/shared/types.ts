export type LeakCategory =
  | 'PERSON'
  | 'ORG'
  | 'AMOUNT'
  | 'EMAIL'
  | 'PHONE'
  | 'SECRET'
  | 'LOCATION'
  | 'CUSTOM';

export type MaskingStyle = 'exact' | 'context-rich';

export interface DetectedLeak {
  id: string;
  original: string;
  placeholder: string;
  category: LeakCategory;
  reason: string;
  contextHint?: string; // Safe non-identifying descriptor to preserve LLM output quality
  source: 'on-device-ai' | 'local-regex' | 'custom-watchlist' | 'cloud-fallback';
  confidence: 'high' | 'medium';
}

export interface InferenceEngineStatus {
  mode: 'on-device' | 'cloud-fallback' | 'local-regex-only';
  modelLabel: string;
  latencyMs: number;
  note?: string;
}

export interface LocalScanResult {
  originalPrompt: string;
  maskedPrompt: string;
  leaks: DetectedLeak[];
  tokenMap: Record<string, string>; // placeholder -> original
  maskingStyle: MaskingStyle;
  engine: InferenceEngineStatus;
  scannedAt: number;
}

export interface CloudAuditResult {
  riskLevel: 'low' | 'medium' | 'high';
  reidentificationWarnings: string[];
  rewrittenMaskedPrompt: string;
  tokensPreserved: boolean;
  missingTokens: string[];
  explanation: string;
  modelUsed: string;
  latencyMs: number;
}

export interface RemotePolicyConfig {
  cloudModelName: string;
  fallbackModelName: string;
  sensitivityLevel: 'standard' | 'strict';
  enableMosaicAudit: boolean;
  minPromptLengthForAi: number;
}

export interface CustomRule {
  id: string;
  keyword: string;
  category: LeakCategory;
}

export interface ProtectionStats {
  totalPromptsProtected: number;
  totalSecretsMasked: number;
  onDeviceScans: number;
  cloudAudits: number;
  responsesRestored: number;
}

export interface RestoredLogItem {
  placeholder: string;
  original: string;
  restoredAt: number;
}

export interface ActiveDraftPayload {
  text: string;
  host: string;
  url: string;
  updatedAt: number;
  intercepted?: boolean;
  triggerCloudAudit?: boolean;
}

export type ExtensionMessage =
  | { type: 'OPEN_SIDEPANEL'; triggerCloudAudit?: boolean }
  | { type: 'PROMPT_CAPTURED'; payload: ActiveDraftPayload }
  | { type: 'GET_ACTIVE_DRAFT' }
  | {
      type: 'APPLY_MASKED_PROMPT';
      maskedText: string;
      tokenMap: Record<string, string>;
      autoSubmit?: boolean;
    }
  | { type: 'SYNC_TOKEN_MAP'; tokenMap: Record<string, string> }
  | { type: 'RESPONSE_RESTORED'; count: number; items?: RestoredLogItem[] }
  | { type: 'REQUEST_SCAN_ACTIVE_INPUT' }
  | { type: 'STATS_DELTA'; deltas: Partial<ProtectionStats> };
