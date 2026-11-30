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
  contextHint?: string;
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
  tokenMap: Record<string, string>;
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
  totalScans: number;
  onDeviceScans: number;
  cloudFallbackScans: number;
  localGuardScans: number;
  totalPromptsProtected: number;
  totalSecretsMasked: number;
  cloudAudits: number;
  responsesRestored: number;
}

export interface AuditLogEntry {
  id: string;
  timestamp: number;
  host: string;
  step: 'step1-scan' | 'step1-masked' | 'step2-cloud-audit' | 'step3-restored' | 'bypassed';
  engineMode: 'on-device' | 'cloud-fallback' | 'local-regex-only' | 'cloud-audit' | 'local-dom';
  modelLabel: string;
  details: string;
  secretsCount: number;
  latencyMs?: number;
  tokensPreview?: string[];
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
}

export type ExtensionMessage =
  | { type: 'LOAD_CHAT_VAULT'; chat: string }
  | { type: 'SAVE_CHAT_VAULT'; chat: string; tokenMap: Record<string, string> }
  | { type: 'CAN_USE_CLOUD' }
  | { type: 'OPEN_SIDEPANEL' }
  | { type: 'OFFSCREEN_PING' }
  | { type: 'PROMPT_CAPTURED'; payload: ActiveDraftPayload }
  | {
      type: 'RUN_STEP1_HYBRID';
      text: string;
      host: string;
      maskingStyle: MaskingStyle;
      existingTokenMap: Record<string, string>;
      priority?: 'live' | 'submit';
    }
  | {
      type: 'OFFSCREEN_STEP1_HYBRID';
      text: string;
      maskingStyle: MaskingStyle;
      existingTokenMap: Record<string, string>;
      customRules: CustomRule[];
      strictLocal: boolean;
      priority?: 'live' | 'submit';
    }
  | {
      type: 'RUN_STEP2_CLOUD_AUDIT';
      maskedPrompt: string;
      tokenMap: Record<string, string>;
      host: string;
    }
  | {
      type: 'OFFSCREEN_STEP2_CLOUD_AUDIT';
      maskedPrompt: string;
      tokenMap: Record<string, string>;
    }
  | { type: 'APPEND_AUDIT_LOG'; entry: Omit<AuditLogEntry, 'id' | 'timestamp'> }
  | { type: 'RESPONSE_RESTORED'; count: number; host?: string; items?: RestoredLogItem[] }
  | { type: 'STATS_DELTA'; deltas: Partial<ProtectionStats> };
