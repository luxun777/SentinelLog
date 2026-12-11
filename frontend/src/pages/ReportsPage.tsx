import { useCallback, useEffect, useState } from "react";
import { Download, FileSpreadsheet, FileText } from "lucide-react";
import { Badge } from "@/components/ui/Badge";
import { Button } from "@/components/ui/Button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/Card";
import { EmptyState } from "@/components/ui/EmptyState";
import { useToast } from "@/hooks/useToast";
import { toIsoOrUndefined } from "@/lib/utils";
import { api } from "@/services/api";

export function ReportsPage() {
  const [startDate, setStartDate] = useState("");
  const [endDate, setEndDate] = useState("");
  const [preview, setPreview] = useState<Record<string, any> | null>(null);
  const [loading, setLoading] = useState(true);
  const [downloading, setDownloading] = useState<string | null>(null);
  const { notify } = useToast();

  const loadPreview = useCallback(async () => {
    setLoading(true);
    try {
      const data = await api.getReportPreview({
        start_date: toIsoOrUndefined(startDate),
        end_date: toIsoOrUndefined(endDate),
      });
      setPreview(data);
    } catch (err) {
      notify(err instanceof Error ? err.message : "Failed to load report preview", "error");
    } finally {
      setLoading(false);
    }
  }, [startDate, endDate, notify]);

  useEffect(() => {
    loadPreview();
  }, [loadPreview]);

  const handleDownload = async (format: "csv" | "json" | "pdf") => {
    setDownloading(format);
    try {
      const blob = await api.downloadReport({
        start_date: toIsoOrUndefined(startDate),
        end_date: toIsoOrUndefined(endDate),
        format,
      });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = `sentinellog_report.${format}`;
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);
      notify(`Downloaded ${format.toUpperCase()} report.`, "success");
    } catch (err) {
      notify(err instanceof Error ? err.message : "Report download failed", "error");
    } finally {
      setDownloading(null);
    }
  };

  const summary = preview?.summary as Record<string, number> | undefined;
  const topIps = (preview?.top_source_ips as any[]) || [];
  const topUsers = (preview?.targeted_usernames as any[]) || [];
  const alerts = (preview?.alerts as any[]) || [];

  return (
    <div className="space-y-6">
      <Card>
        <CardHeader>
          <CardTitle>Generate Security Analysis Report</CardTitle>
        </CardHeader>
        <CardContent className="flex flex-wrap items-end justify-between gap-4">
          <div className="flex flex-wrap items-end gap-3">
            <div>
              <label className="mb-1 block text-xs text-[#94A3B8]">Start Date</label>
              <input
                type="datetime-local"
                value={startDate}
                onChange={(e) => setStartDate(e.target.value)}
                className="rounded-md border border-slate-700 bg-[#0B0F19] px-3 py-1.5 text-sm text-slate-100"
              />
            </div>
            <div>
              <label className="mb-1 block text-xs text-[#94A3B8]">End Date</label>
              <input
                type="datetime-local"
                value={endDate}
                onChange={(e) => setEndDate(e.target.value)}
                className="rounded-md border border-slate-700 bg-[#0B0F19] px-3 py-1.5 text-sm text-slate-100"
              />
            </div>
            <Button size="sm" variant="secondary" onClick={loadPreview} disabled={loading}>
              Refresh Preview
            </Button>
          </div>

          <div className="flex flex-wrap gap-2">
            <Button size="sm" onClick={() => handleDownload("csv")} disabled={downloading !== null}>
              <FileSpreadsheet className="h-4 w-4" />
              {downloading === "csv" ? "Generating..." : "Export CSV"}
            </Button>
            <Button size="sm" onClick={() => handleDownload("json")} disabled={downloading !== null}>
              <Download className="h-4 w-4" />
              {downloading === "json" ? "Generating..." : "Export JSON"}
            </Button>
            <Button size="sm" onClick={() => handleDownload("pdf")} disabled={downloading !== null}>
              <FileText className="h-4 w-4" />
              {downloading === "pdf" ? "Generating..." : "Export PDF"}
            </Button>
          </div>
        </CardContent>
      </Card>

      {loading ? (
        <div className="py-8 text-center text-sm text-[#94A3B8]">Building report summary from SQLite...</div>
      ) : !preview || (summary && summary.total_events === 0) ? (
        <EmptyState
          title="No events in selected date range"
          description="You can still export an empty report or ingest logs first to include real events, top IPs, and alerts."
        />
      ) : (
        <div className="space-y-5">
          <div className="grid grid-cols-2 gap-4 sm:grid-cols-3 lg:grid-cols-6">
            <Stat label="Total Events" value={summary?.total_events ?? 0} />
            <Stat label="Successful Logins" value={summary?.successful_logins ?? 0} />
            <Stat label="Failed Logins" value={summary?.failed_logins ?? 0} />
            <Stat label="Unique Source IPs" value={summary?.unique_source_ips ?? 0} />
            <Stat label="Active Alerts" value={summary?.active_alerts ?? 0} />
            <Stat label="Critical Alerts" value={summary?.critical_alerts ?? 0} />
          </div>

          <div className="grid grid-cols-1 gap-5 lg:grid-cols-2">
            <Card>
              <CardHeader>
                <CardTitle>Top Source IPs ({topIps.length})</CardTitle>
              </CardHeader>
              <CardContent>
                <table className="w-full text-left text-xs">
                  <thead className="border-b border-slate-800 text-[#94A3B8]">
                    <tr>
                      <th className="py-2">IP</th>
                      <th className="py-2">Class</th>
                      <th className="py-2 text-right">Failed</th>
                      <th className="py-2 text-right">Total</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800/70">
                    {topIps.map((ip) => (
                      <tr key={ip.source_ip}>
                        <td className="py-2 font-mono text-[#22D3EE]">{ip.source_ip}</td>
                        <td className="py-2">{ip.classification}</td>
                        <td className="py-2 text-right text-red-400">{ip.failed_events}</td>
                        <td className="py-2 text-right">{ip.total_events}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </CardContent>
            </Card>

            <Card>
              <CardHeader>
                <CardTitle>Targeted Usernames ({topUsers.length})</CardTitle>
              </CardHeader>
              <CardContent>
                <table className="w-full text-left text-xs">
                  <thead className="border-b border-slate-800 text-[#94A3B8]">
                    <tr>
                      <th className="py-2">Username</th>
                      <th className="py-2 text-right">Failed</th>
                      <th className="py-2 text-right">Success</th>
                      <th className="py-2 text-right">Distinct IPs</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800/70">
                    {topUsers.map((u) => (
                      <tr key={u.username}>
                        <td className="py-2 font-mono text-slate-200">{u.username}</td>
                        <td className="py-2 text-right text-red-400">{u.failed_logins}</td>
                        <td className="py-2 text-right text-emerald-400">{u.successful_logins}</td>
                        <td className="py-2 text-right">{u.distinct_ips}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </CardContent>
            </Card>
          </div>

          <Card>
            <CardHeader>
              <CardTitle>Detection Alerts & Investigation Summaries ({alerts.length})</CardTitle>
            </CardHeader>
            <CardContent>
              {alerts.length === 0 ? (
                <p className="text-xs text-[#94A3B8]">No detection alerts in the selected range.</p>
              ) : (
                <div className="overflow-x-auto">
                  <table className="w-full text-left text-xs">
                    <thead className="border-b border-slate-800 text-[#94A3B8]">
                      <tr>
                        <th className="py-2 pr-3">Rule</th>
                        <th className="py-2 pr-3">Severity</th>
                        <th className="py-2 pr-3">Status</th>
                        <th className="py-2 pr-3">IP / Account</th>
                        <th className="py-2 text-right">Events</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-800/70">
                      {alerts.map((a) => (
                        <tr key={a.id}>
                          <td className="py-2 pr-3 font-medium text-slate-200">{a.rule_name}</td>
                          <td className="py-2 pr-3">
                            <Badge value={a.severity} variant="severity" />
                          </td>
                          <td className="py-2 pr-3">
                            <Badge value={a.status} />
                          </td>
                          <td className="py-2 pr-3 font-mono text-[#94A3B8]">
                            {a.source_ip || "—"} / {a.affected_username || "—"}
                          </td>
                          <td className="py-2 text-right font-mono">{a.event_count}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </CardContent>
          </Card>
        </div>
      )}
    </div>
  );
}

function Stat({ label, value }: { label: string; value: number }) {
  return (
    <Card>
      <CardContent className="p-4">
        <div className="text-xs text-[#94A3B8]">{label}</div>
        <div className="mt-1 text-xl font-bold text-slate-100">{value.toLocaleString()}</div>
      </CardContent>
    </Card>
  );
}
