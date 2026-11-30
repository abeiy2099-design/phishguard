export type Verdict = "phishing" | "suspicious" | "safe";
export type Status = "queued" | "running" | "done" | "failed";
export type Severity = "high" | "medium" | "low" | "info";

export interface AnalysisSummary {
  id: string;
  status: Status;
  source: "paste" | "upload" | "gmail";
  filename: string | null;
  subject: string | null;
  from_addr: string | null;
  score: number | null;
  level: "low" | "medium" | "high" | null;
  verdict: Verdict | null;
  created_at: string;
  finished_at: string | null;
}

export interface Signal {
  id: string;
  title: string;
  severity: Severity;
  points: number;
  detail: string;
  evidence: string[];
}

export interface AiSection {
  status: "ok" | "cached" | "recorded" | "skipped" | "refused" | "error";
  reason?: string;
  verdict?: Verdict;
  confidence?: "low" | "medium" | "high";
  summary?: string;
  reasons?: { signal_id: string; explanation: string }[];
  recommended_action?: string;
  dropped_reasons?: number;
  model?: string;
  cost_usd?: number | null;
}

export interface Check {
  id: string;
  label: string;
  status: "pass" | "warn" | "fail" | "unavailable" | "none";
  detail: string;
}

export interface AnalysisResult {
  score: number;
  level: "low" | "medium" | "high";
  signals: Signal[];
  summary: {
    subject: string;
    from_name: string;
    from_addr: string;
    reply_to: string;
    return_path: string;
    to: string[];
    date: string;
    message_id: string;
    auth_results: string;
  };
  received: string[];
  links: { href: string; text: string; host: string }[];
  attachments: { filename: string; content_type: string; size: number; sha256: string }[];
  checks?: Check[];
  ai?: AiSection;
  final?: { verdict: Verdict; source: "ai" | "ai+rules" | "rules"; disagreement: boolean; note?: string };
}

export interface AnalysisDetail extends AnalysisSummary {
  result: AnalysisResult | null;
  error: string | null;
}

export interface GmailStatus {
  configured: boolean;
  connected: boolean;
  email: string | null;
}
