import type {
  AlertListResponse,
  AlertStatus,
  AppSettings,
  DetectionAlert,
  DetectionRule,
  EventListResponse,
  HourlyPoint,
  IngestionJob,
  InvestigationNote,
  IpAnalysisDetail,
  MonitoringStatusResponse,
  MonitoredSource,
  NormalizedEvent,
  OverviewAnalytics,
  SeverityLevel,
  TopIpStat,
  TopUserStat,
} from "@/types";

const API_BASE = import.meta.env.VITE_API_BASE_URL || "";

function extractApiError(body: unknown, fallbackStatus: number): string {
  if (body && typeof body === "object" && "detail" in body) {
    const detail = (body as { detail: unknown }).detail;
    if (typeof detail === "string") return detail;
    if (Array.isArray(detail) && detail.length > 0) {
      return detail
        .map((item) => {
          if (item && typeof item === "object" && "msg" in item) {
            const loc = Array.isArray((item as { loc?: unknown[] }).loc)
              ? (item as { loc: unknown[] }).loc.slice(1).join(".")
              : "";
            return loc ? `${loc}: ${(item as { msg: string }).msg}` : String((item as { msg: string }).msg);
          }
          return JSON.stringify(item);
        })
        .join("; ");
    }
  }
  return `Request failed with status ${fallbackStatus}`;
}

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await fetch(`${API_BASE}${path}`, init);
  if (!res.ok) {
    let detail = `Request failed with status ${res.status}`;
    try {
      const body = await res.json();
      detail = extractApiError(body, res.status);
    } catch {
      // ignore non-json error bodies
    }
    throw new Error(detail);
  }
  return res.json() as Promise<T>;
}

function buildQuery(params: Record<string, string | number | boolean | undefined | null>): string {
  const sp = new URLSearchParams();
  Object.entries(params).forEach(([k, v]) => {
    if (v !== undefined && v !== null && String(v).trim() !== "") {
      sp.set(k, String(v));
    }
  });
  const qs = sp.toString();
  return qs ? `?${qs}` : "";
}

export const api = {
  health: () => request<{ status: string; service: string }>("/api/health"),

  // Ingestion
  uploadLogs: async (
    files: File[],
    sourceType: string,
    onProgress?: (percent: number) => void
  ): Promise<IngestionJob[]> => {
    const form = new FormData();
    files.forEach((f) => form.append("files", f));
    form.append("source_type", sourceType);

    if (typeof XMLHttpRequest !== "undefined" && onProgress) {
      return new Promise<IngestionJob[]>((resolve, reject) => {
        const xhr = new XMLHttpRequest();
        xhr.open("POST", `${API_BASE}/api/ingestion/upload`);
        xhr.upload.onprogress = (evt) => {
          if (evt.lengthComputable) {
            onProgress(Math.round((evt.loaded / evt.total) * 100));
          }
        };
        xhr.onload = () => {
          if (xhr.status >= 200 && xhr.status < 300) {
            try {
              resolve(JSON.parse(xhr.responseText) as IngestionJob[]);
            } catch {
              reject(new Error("Invalid JSON response from upload endpoint."));
            }
          } else {
            try {
              const errBody = JSON.parse(xhr.responseText);
              reject(new Error(errBody.detail || `Upload failed (${xhr.status})`));
            } catch {
              reject(new Error(`Upload failed with status ${xhr.status}`));
            }
          }
        };
        xhr.onerror = () => reject(new Error("Network error while uploading logs."));
        xhr.send(form);
      });
    }

    return request<IngestionJob[]>("/api/ingestion/upload", {
      method: "POST",
      body: form,
    });
  },
  listJobs: () => request<IngestionJob[]>("/api/ingestion/jobs"),
  getJob: (jobId: number) => request<IngestionJob>(`/api/ingestion/jobs/${jobId}`),
  reprocessJob: (jobId: number) =>
    request<IngestionJob>(`/api/ingestion/jobs/${jobId}/reprocess`, { method: "POST" }),

  // Analytics
  getOverview: (params: Record<string, string | undefined>) =>
    request<OverviewAnalytics>(`/api/analytics/overview${buildQuery(params)}`),
  getHourly: (params: Record<string, string | undefined>) =>
    request<HourlyPoint[]>(`/api/analytics/hourly${buildQuery(params)}`),
  getTopIps: (params: Record<string, string | number | undefined>) =>
    request<TopIpStat[]>(`/api/analytics/top-ips${buildQuery(params)}`),
  getTopUsers: (params: Record<string, string | number | undefined>) =>
    request<TopUserStat[]>(`/api/analytics/top-users${buildQuery(params)}`),

  // Events
  listEvents: (params: Record<string, string | number | undefined>) =>
    request<EventListResponse>(`/api/events${buildQuery(params)}`),
  getEvent: (eventId: number) => request<NormalizedEvent>(`/api/events/${eventId}`),
  getEventsExportUrl: (format: "csv" | "json", params: Record<string, string | undefined>) =>
    `${API_BASE}/api/events/export${buildQuery({ ...params, format })}`,

  // Alerts & Investigations
  listAlerts: (params: Record<string, string | number | undefined>) =>
    request<AlertListResponse>(`/api/alerts${buildQuery(params)}`),
  getAlert: (alertId: number) => request<DetectionAlert>(`/api/alerts/${alertId}`),
  getAlertCorrelation: (alertId: number) =>
    request<{
      by_source_ip: Record<string, number>;
      by_username: Record<string, number>;
      related_events: NormalizedEvent[];
    }>(`/api/alerts/${alertId}/correlation`),
  updateAlert: (alertId: number, payload: { status?: AlertStatus; severity?: SeverityLevel }) =>
    request<DetectionAlert>(`/api/alerts/${alertId}`, {
      method: "PATCH",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    }),
  addAlertNote: (alertId: number, author: string, note: string) =>
    request<InvestigationNote>(`/api/alerts/${alertId}/notes`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ author, note }),
    }),

  // IP Analysis
  listObservedIps: (limit = 25) =>
    request<{
      unique_source_ip_count: number;
      ips: TopIpStat[];
      most_targeted_usernames: TopUserStat[];
    }>(`/api/ip?limit=${limit}`),
  inspectIp: (ipAddress: string, checkReputation = false) =>
    request<IpAnalysisDetail>(
      `/api/ip/${encodeURIComponent(ipAddress)}${buildQuery({ check_reputation: checkReputation })}`
    ),

  // Rules
  listRules: () => request<DetectionRule[]>("/api/rules"),
  createRule: (payload: Partial<DetectionRule>) =>
    request<DetectionRule>("/api/rules", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    }),
  updateRule: (ruleId: number, payload: Partial<DetectionRule>) =>
    request<DetectionRule>(`/api/rules/${ruleId}`, {
      method: "PATCH",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    }),
  evaluateRules: () =>
    request<{ alerts_triggered_or_updated: number }>("/api/rules/evaluate", {
      method: "POST",
    }),

  // Live Monitoring
  getMonitoringStatus: () => request<MonitoringStatusResponse>("/api/monitoring/status"),
  startMonitoring: (payload: { file_path: string; source_type: string; name?: string }) =>
    request<MonitoredSource>("/api/monitoring/start", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    }),
  stopMonitoring: (source_id: number) =>
    request<MonitoredSource>("/api/monitoring/stop", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ source_id }),
    }),

  // Reports
  getReportPreview: (params: Record<string, string | undefined>) =>
    request<Record<string, unknown>>(`/api/reports${buildQuery(params)}`),
  downloadReport: async (payload: {
    start_date?: string;
    end_date?: string;
    format: "csv" | "json" | "pdf";
  }): Promise<Blob> => {
    const res = await fetch(`${API_BASE}/api/reports/generate`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });
    if (!res.ok) {
      throw new Error(`Failed to generate ${payload.format.toUpperCase()} report`);
    }
    return res.blob();
  },

  // Settings & Audit
  getSettings: () => request<AppSettings>("/api/settings"),
  updateSettings: (payload: { local_timezone?: string; allowed_monitor_dirs?: string[] }) =>
    request<AppSettings>("/api/settings", {
      method: "PATCH",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    }),
  listAuditLogs: () =>
    request<
      {
        id: number;
        action: string;
        entity_type: string;
        entity_id: string;
        actor: string;
        details: string | null;
        created_at: string;
      }[]
    >("/api/audit-logs"),
};

export function getWebSocketUrl(): string {
  const wsEnv = import.meta.env.VITE_WS_BASE_URL;
  if (wsEnv) return `${wsEnv}/ws/events`;
  const proto = window.location.protocol === "https:" ? "wss:" : "ws:";
  return `${proto}//${window.location.host}/ws/events`;
}
