export type User = {
  id: string;
  email: string;
  username: string;
  role: "USER" | "ANALYST" | "ADMIN";
  is_verified: boolean;
  is_active: boolean;
  created_at: string;
};
export type Indicator = {
  type: string;
  description: string;
  weight: number;
  severity: string;
  source: string;
};
export type Scan = {
  model_threshold?: number | null;
  reputation?: {
    status: string;
    source: string;
    matched: boolean;
    entries: number;
    downloaded_at?: number;
  } | null;
  id: string;
  scan_type: "url" | "email";
  sanitized_input: string;
  risk_score: number;
  classification: string;
  analysis_mode: string;
  model_version: string | null;
  prediction_probability: number | null;
  created_at: string;
  indicators: Indicator[];
  explanation: string;
  recommendations: string[];
  limitations: string[];
  extracted_urls?: { url: string; risk_score: number }[];
  sender_analysis?: { domain: string; reply_to_mismatch: boolean };
  attachments?: { extension: string; content_type: string; size: number }[];
};
export type ScanList = {
  items: Scan[];
  total: number;
  page: number;
  size: number;
};
export type Overview = {
  total_scans: number;
  url_scans: number;
  email_scans: number;
  high_risk: number;
  low_risk: number;
  suspicious: number;
};
export type Model = {
  kind: string;
  available: boolean;
  metadata: Record<string, unknown> | null;
};
