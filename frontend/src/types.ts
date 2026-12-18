export type TargetType = 'domain' | 'ip' | 'email' | 'username' | 'company' | 'query' | 'image' | 'video';

export type VerificationStatus =
  | 'Observed'
  | 'Independently corroborated'
  | 'Unverified'
  | 'Contradicted'
  | 'Unavailable';

export type ConfidenceLevel = 'High' | 'Medium' | 'Low';

export type ProviderRunStatus =
  | 'running'
  | 'ok'
  | 'empty'
  | 'failed'
  | 'unavailable'
  | 'skipped'
  | 'not_configured';

export interface ProviderState {
  status: ProviderRunStatus;
  count?: number;
  detail?: string;
}

export interface Classification {
  type: TargetType;
  value: string;
  label: string;
}

export interface Finding {
  id: string;
  inv: string;
  entity: string;
  type: string;
  value: string;
  source: string;
  url: string;
  provider: string;
  status: VerificationStatus;
  conf: ConfidenceLevel;
  why: string;
  ts: string;
  method: string;
  ai: boolean;
  category?: string;
  relevance?: number;
}

export interface Investigation {
  id: string;
  input: string;
  types: TargetType[];
  ts: string;
  dup: number;
  ho?: { type: TargetType; value: string };
  suggestedDomains?: string[];
}

export interface MediaFrame {
  t: number;
  dhash: string;
  jpeg_b64: string;
  ocr?: string;
}

export interface GapItem {
  category: string;
  reason: string;
  queries: string[];
}

export interface CorrelationCluster {
  basis: string;
  ids: string[];
  providers: string[];
  corroborated: boolean;
}

export interface CorrelationLink {
  basis: string;
  ids: string[];
  confidence: ConfidenceLevel;
  note: string;
}

export interface CorrelationResult {
  clusters: CorrelationCluster[];
  links: CorrelationLink[];
}

export interface AIResult {
  out: string;
  model: string;
  ts: string;
  inv: string;
  mode?: string;
  task?: string;
}

export interface AppConfig {
  backend: string;
  ai: string;
  token: string;
  ret: number;
  site: boolean;
  off: Record<string, boolean>;
  custom: string;
  last: Record<string, string>;
  reducedMotion: boolean;
  showGlobe: boolean;
}

export type WorkspaceTab =
  | 'overview'
  | 'findings'
  | 'sources'
  | 'relationships'
  | 'timeline'
  | 'media'
  | 'search'
  | 'ai'
  | 'reports';
