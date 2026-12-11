export type SeverityLevel = "Critical" | "High" | "Medium" | "Low";
export type AlertStatus = "New" | "Investigating" | "Resolved" | "False Positive";

export interface ParsingErrorItem {
  id: number;
  line_number: number;
  raw_line: string;
  error_reason: string;
  source_type: string;
  created_at: string;
}

export interface IngestionJob {
  id: number;
  job_uid: string;
  log_source_id: number | null;
  filename: string;
  file_size_bytes: number;
  source_type: string;
  status: string;
  total_lines: number;
  parsed_events: number;
  failed_lines: number;
  duplicate_events: number;
  alerts_generated: number;
  error_message: string | null;
  started_at: string;
  completed_at: string | null;
  parsing_errors?: ParsingErrorItem[];
}

export interface NormalizedEvent {
  id: number;
  event_uid: string;
  timestamp: string;
  source_ip: string | null;
  destination_ip: string | null;
  username: string | null;
  hostname: string | null;
  event_category: string;
  event_action: string;
  event_outcome: string;
  source_type: string;
  protocol: string | null;
  http_method: string | null;
  requested_url: string | null;
  http_status: number | null;
  windows_event_id: number | null;
  parser_status: string;
  raw_log: string | null;
  extra_data: Record<string, unknown>;
  associated_alert_ids: number[];
}

export interface EventListResponse {
  items: NormalizedEvent[];
  total: number;
  page: number;
  page_size: number;
  total_pages: number;
}

export interface InvestigationNote {
  id: number;
  alert_id: number;
  author: string;
  note: string;
  created_at: string;
}

export interface DetectionAlert {
  id: number;
  alert_uid: string;
  detection_rule_id: number;
  rule_key: string | null;
  rule_name: string;
  severity: SeverityLevel;
  source_ip: string | null;
  affected_username: string | null;
  event_count: number;
  first_seen: string;
  last_seen: string;
  description: string;
  detection_timestamp: string;
  status: AlertStatus;
  evidence_event_ids: number[];
  rule_description?: string | null;
  evidence_events?: NormalizedEvent[];
  notes?: InvestigationNote[];
}

export interface AlertListResponse {
  items: DetectionAlert[];
  total: number;
  page: number;
  page_size: number;
}

export interface TopIpStat {
  source_ip: string;
  classification: string;
  is_private: boolean;
  total_events: number;
  failed_events: number;
  success_events: number;
  distinct_users: number;
  first_seen: string | null;
  last_seen: string | null;
}

export interface TopUserStat {
  username: string;
  total_events: number;
  failed_logins: number;
  successful_logins: number;
  distinct_ips: number;
  first_seen: string | null;
  last_seen: string | null;
}

export interface OverviewAnalytics {
  metrics: {
    total_events: number;
    successful_logins: number;
    failed_logins: number;
    unique_source_ips: number;
    active_alerts: number;
    critical_alerts: number;
  };
  auth_success_vs_failure: { name: string; count: number }[];
  alert_severity_distribution: { severity: string; count: number }[];
  event_type_distribution: { event_type: string; count: number }[];
  top_suspicious_ips: TopIpStat[];
  most_targeted_accounts: TopUserStat[];
}

export interface HourlyPoint {
  hour: string;
  total_events: number;
  successful_logins: number;
  failed_logins: number;
}

export interface IpAnalysisDetail {
  ip_info: {
    ip: string;
    is_valid: boolean;
    version: number;
    classification: string;
    is_private: boolean;
    is_loopback: boolean;
    is_reserved: boolean;
  };
  observed_behavior: {
    total_events: number;
    failed_events: number;
    success_events: number;
    first_seen: string | null;
    last_seen: string | null;
    summary: string;
  };
  external_reputation: {
    status: string;
    provider: string | null;
    details?: string;
    abuse_confidence_score?: number;
    country_code?: string;
    isp?: string;
    total_reports?: number;
  };
  targeted_usernames: { username: string; count: number }[];
  activity_timeline: { hour: string; total: number; failures: number; successes: number }[];
  associated_alerts: {
    id: number;
    alert_uid: string;
    rule_name: string;
    severity: string;
    status: string;
    event_count: number;
    first_seen: string;
    last_seen: string;
  }[];
}

export interface DetectionRule {
  id: number;
  rule_key: string;
  name: string;
  description: string;
  severity: SeverityLevel;
  enabled: boolean;
  threshold: number;
  window_minutes: number;
  distinct_target_threshold: number | null;
  config_json: string | null;
  created_at: string;
  updated_at: string;
}

export interface MonitoredSource {
  id: number;
  name: string;
  source_type: string;
  file_path: string | null;
  is_monitored: boolean;
  last_offset: number;
  last_line_number: number;
  status: string;
  last_error: string | null;
  updated_at: string;
}

export interface MonitoringStatusResponse {
  active_count: number;
  allowed_directories: string[];
  sources: MonitoredSource[];
}

export interface AppSettings {
  local_timezone: string;
  allowed_monitor_dirs: string[];
  effective_monitor_dirs: string[];
  external_reputation_configured: boolean;
  max_upload_mb: number;
}
