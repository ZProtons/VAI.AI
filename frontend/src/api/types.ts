export type Scan = {
  id: string;
  target: string;
  profile: string;
  status: string;
  current_stage: string;
  progress: number;
  error: string | null;
  llm_used: boolean;
  running?: boolean;
  created_at: string | null;
  started_at: string | null;
  finished_at: string | null;
};

export type Target = {
  id: string;
  scan_id: string;
  hostname: string;
  ip: string | null;
  status_code: number | null;
  title: string | null;
  tech: string[];
  is_live: boolean;
  source: string;
};

export type Finding = {
  id: string;
  scan_id: string;
  target: string;
  template_id: string;
  template_name: string;
  severity: string;
  confidence: string;
  description: string | null;
  reference: string | null;
  summary: string | null;
  explanation: string | null;
  remediation: string | null;
  ai_severity: string | null;
  duplicate_of: string | null;
  ai_score: number | null;
  ai_processed: boolean;
  extracted: Record<string, unknown> | string[] | null;
  matcher_name: string | null;
  raw: string | null;
};

export type Report = {
  id: string;
  scan_id: string;
  kind: string;
  path: string;
};

export type Results = {
  scan_id: string;
  findings: Finding[];
  targets: Target[];
  reports: Report[];
};

export type WsEvent = {
  type: string;
  ts?: string;
  [key: string]: unknown;
};
