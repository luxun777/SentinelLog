import { useCallback, useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { AlertTriangle, CheckCircle2, Globe, RefreshCw, ShieldAlert, Terminal, XCircle } from "lucide-react";
import {
  AlertSeverityChart,
  AuthActivityTimelineChart,
  AuthOutcomeChart,
  EventTypeDistributionChart,
  HourlyFailedLoginChart,
  TopSourceIpsChart,
  TopTargetedUsersChart,
} from "@/charts/DashboardCharts";
import { Badge } from "@/components/ui/Badge";
import { Button } from "@/components/ui/Button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/Card";
import { EmptyState } from "@/components/ui/EmptyState";
import { toIsoOrUndefined } from "@/lib/utils";
import { api, getWebSocketUrl } from "@/services/api";
import type { HourlyPoint, OverviewAnalytics, TopIpStat, TopUserStat } from "@/types";

export function OverviewPage() {
  const [range, setRange] = useState<string>("all");
  const [startDate, setStartDate] = useState<string>("");
  const [endDate, setEndDate] = useState<string>("");
  const [sourceIp, setSourceIp] = useState<string>("");
  const [username, setUsername] = useState<string>("");
  const [eventType, setEventType] = useState<string>("");

  const [overview, setOverview] = useState<OverviewAnalytics | null>(null);
  const [hourly, setHourly] = useState<HourlyPoint[]>([]);
  const [topIps, setTopIps] = useState<TopIpStat[]>([]);
  const [topUsers, setTopUsers] = useState<TopUserStat[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const loadDashboard = useCallback(async () => {
    setLoading(true);
    setError(null);
    const params: Record<string, string | undefined> = {
      range: range === "custom" || range === "all" ? undefined : range,
      start_date: range === "custom" ? toIsoOrUndefined(startDate) : undefined,
      end_date: range === "custom" ? toIsoOrUndefined(endDate) : undefined,
      source_ip: sourceIp.trim() || undefined,
      username: username.trim() || undefined,
      event_type: eventType || undefined,
    };

    try {
      const [ov, hr, ips, users] = await Promise.all([
        api.getOverview(params),
        api.getHourly(params),
        api.getTopIps({ ...params, limit: 10 }),
        api.getTopUsers({ ...params, limit: 10 }),
      ]);
      setOverview(ov);
      setHourly(hr);
      setTopIps(ips);
      setTopUsers(users);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load dashboard analytics.");
    } finally {
      setLoading(false);
    }
  }, [range, startDate, endDate, sourceIp, username, eventType]);

  useEffect(() => {
    loadDashboard();
  }, [loadDashboard]);

  // Refresh dashboard metrics automatically on WebSocket live updates
  useEffect(() => {
    const ws = new WebSocket(getWebSocketUrl());
    ws.onmessage = (evt) => {
      try {
        const msg = JSON.parse(evt.data);
        if (msg.type === "live_update" || msg.type === "ingestion_completed") {
          loadDashboard();
        }
      } catch {
        // ignore
      }
    };
    return () => ws.close();
  }, [loadDashboard]);

  const resetFilters = () => {
    setRange("all");
    setStartDate("");
    setEndDate("");
    setSourceIp("");
    setUsername("");
    setEventType("");
  };

  const metrics = overview?.metrics;

  return (
    <div className="space-y-6">
      {/* Filter Bar */}
      <Card>
        <CardContent className="flex flex-wrap items-end gap-3 py-4">
          <div>
            <label className="mb-1 block text-xs text-[#94A3B8]">Timeframe</label>
            <select
              value={range}
              onChange={(e) => setRange(e.target.value)}
              className="rounded-md border border-slate-700 bg-[#0B0F19] px-3 py-1.5 text-sm text-slate-100"
            >
              <option value="all">All Time</option>
              <option value="24h">Last 24 Hours</option>
              <option value="7d">Last 7 Days</option>
              <option value="30d">Last 30 Days</option>
              <option value="custom">Custom Date Range</option>
            </select>
          </div>

          {range === "custom" && (
            <>
              <div>
                <label className="mb-1 block text-xs text-[#94A3B8]">Start UTC/Local</label>
                <input
                  type="datetime-local"
                  value={startDate}
                  onChange={(e) => setStartDate(e.target.value)}
                  className="rounded-md border border-slate-700 bg-[#0B0F19] px-3 py-1.5 text-sm text-slate-100"
                />
              </div>
              <div>
                <label className="mb-1 block text-xs text-[#94A3B8]">End UTC/Local</label>
                <input
                  type="datetime-local"
                  value={endDate}
                  onChange={(e) => setEndDate(e.target.value)}
                  className="rounded-md border border-slate-700 bg-[#0B0F19] px-3 py-1.5 text-sm text-slate-100"
                />
              </div>
            </>
          )}

          <div>
            <label className="mb-1 block text-xs text-[#94A3B8]">Source IP</label>
            <input
              type="text"
              placeholder="e.g. 203.0.113.10"
              value={sourceIp}
              onChange={(e) => setSourceIp(e.target.value)}
              className="w-40 rounded-md border border-slate-700 bg-[#0B0F19] px-3 py-1.5 text-sm text-slate-100 placeholder:text-slate-600"
            />
          </div>

          <div>
            <label className="mb-1 block text-xs text-[#94A3B8]">Username</label>
            <input
              type="text"
              placeholder="e.g. admin"
              value={username}
              onChange={(e) => setUsername(e.target.value)}
              className="w-36 rounded-md border border-slate-700 bg-[#0B0F19] px-3 py-1.5 text-sm text-slate-100 placeholder:text-slate-600"
            />
          </div>

          <div>
            <label className="mb-1 block text-xs text-[#94A3B8]">Event Type</label>
            <select
              value={eventType}
              onChange={(e) => setEventType(e.target.value)}
              className="rounded-md border border-slate-700 bg-[#0B0F19] px-3 py-1.5 text-sm text-slate-100"
            >
              <option value="">All Categories</option>
              <option value="authentication">Authentication</option>
              <option value="web">Web</option>
              <option value="account_management">Account Management</option>
              <option value="privilege">Privilege</option>
              <option value="process">Process</option>
              <option value="service">Service</option>
            </select>
          </div>

          <div className="flex gap-2">
            <Button size="sm" onClick={loadDashboard} disabled={loading}>
              <RefreshCw className={`h-3.5 w-3.5 ${loading ? "animate-spin" : ""}`} />
              Refresh
            </Button>
            <Button size="sm" variant="secondary" onClick={resetFilters}>
              Reset
            </Button>
          </div>
        </CardContent>
      </Card>

      {error && (
        <div className="rounded-lg border border-red-500/40 bg-red-500/10 p-4 text-sm text-red-300">
          {error}
        </div>
      )}

      {/* KPI Metrics */}
      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-6">
        <KpiCard label="Total Events" value={metrics?.total_events ?? 0} icon={Terminal} accent="text-[#22D3EE]" />
        <KpiCard label="Successful Logins" value={metrics?.successful_logins ?? 0} icon={CheckCircle2} accent="text-emerald-400" />
        <KpiCard label="Failed Logins" value={metrics?.failed_logins ?? 0} icon={XCircle} accent="text-red-400" />
        <KpiCard label="Unique Source IPs" value={metrics?.unique_source_ips ?? 0} icon={Globe} accent="text-sky-400" />
        <KpiCard label="Active Alerts" value={metrics?.active_alerts ?? 0} icon={AlertTriangle} accent="text-orange-400" />
        <KpiCard label="Critical Alerts" value={metrics?.critical_alerts ?? 0} icon={ShieldAlert} accent="text-red-500" />
      </div>

      {/* Empty Dataset Banner */}
      {!loading && metrics && metrics.total_events === 0 && (
        <EmptyState
          title="No log data ingested yet"
          description="Upload Linux auth logs, Apache/Nginx access logs, or Windows Security CSV/JSON exports in Log Ingestion—or configure a live log file in Live Monitoring—to populate real database-backed analytics."
          action={
            <Link to="/ingestion">
              <Button size="sm">Go to Log Ingestion</Button>
            </Link>
          }
        />
      )}

      {/* Charts Grid (All 7 charts) */}
      <div className="grid grid-cols-1 gap-5 lg:grid-cols-2">
        <Card>
          <CardHeader>
            <CardTitle>Authentication Success vs Failure</CardTitle>
          </CardHeader>
          <CardContent>
            <AuthOutcomeChart data={overview?.auth_success_vs_failure ?? []} />
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle>Hourly Failed Login Trend</CardTitle>
          </CardHeader>
          <CardContent>
            <HourlyFailedLoginChart data={hourly} />
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle>Top 10 Source IPs</CardTitle>
          </CardHeader>
          <CardContent>
            <TopSourceIpsChart data={topIps} />
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle>Top 10 Targeted Usernames</CardTitle>
          </CardHeader>
          <CardContent>
            <TopTargetedUsersChart data={topUsers} />
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle>Alert Severity Distribution</CardTitle>
          </CardHeader>
          <CardContent>
            <AlertSeverityChart data={overview?.alert_severity_distribution ?? []} />
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle>Event Type Distribution</CardTitle>
          </CardHeader>
          <CardContent>
            <EventTypeDistributionChart data={overview?.event_type_distribution ?? []} />
          </CardContent>
        </Card>
      </div>

      <Card>
        <CardHeader>
          <CardTitle>Authentication Activity Timeline</CardTitle>
        </CardHeader>
        <CardContent>
          <AuthActivityTimelineChart data={hourly} />
        </CardContent>
      </Card>

      {/* Summary Tables */}
      <div className="grid grid-cols-1 gap-5 lg:grid-cols-2">
        <Card>
          <CardHeader>
            <CardTitle>Top Suspicious Source IPs</CardTitle>
          </CardHeader>
          <CardContent>
            {overview?.top_suspicious_ips.length ? (
              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs">
                  <thead className="border-b border-slate-800 text-[#94A3B8]">
                    <tr>
                      <th className="py-2">Source IP</th>
                      <th className="py-2">Class</th>
                      <th className="py-2 text-right">Failed</th>
                      <th className="py-2 text-right">Total</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800/70">
                    {overview.top_suspicious_ips.map((ip) => (
                      <tr key={ip.source_ip} className="hover:bg-slate-800/40">
                        <td className="py-2 font-mono text-[#22D3EE]">
                          <Link to={`/ip-analysis?ip=${encodeURIComponent(ip.source_ip)}`} className="hover:underline">
                            {ip.source_ip}
                          </Link>
                        </td>
                        <td className="py-2">
                          <Badge value={ip.classification} variant="neutral" />
                        </td>
                        <td className="py-2 text-right text-red-400">{ip.failed_events}</td>
                        <td className="py-2 text-right text-slate-200">{ip.total_events}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            ) : (
              <EmptyState title="No source IPs" description="No source IPs observed in the selected filter." />
            )}
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle>Most Targeted Accounts</CardTitle>
          </CardHeader>
          <CardContent>
            {overview?.most_targeted_accounts.length ? (
              <div className="overflow-x-auto">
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
                    {overview.most_targeted_accounts.map((u) => (
                      <tr key={u.username} className="hover:bg-slate-800/40">
                        <td className="py-2 font-mono text-slate-100">{u.username}</td>
                        <td className="py-2 text-right text-red-400">{u.failed_logins}</td>
                        <td className="py-2 text-right text-emerald-400">{u.successful_logins}</td>
                        <td className="py-2 text-right text-slate-300">{u.distinct_ips}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            ) : (
              <EmptyState title="No targeted accounts" description="No username activity observed in the selected filter." />
            )}
          </CardContent>
        </Card>
      </div>
    </div>
  );
}

function KpiCard({
  label,
  value,
  icon: Icon,
  accent,
}: {
  label: string;
  value: number;
  icon: typeof Terminal;
  accent: string;
}) {
  return (
    <Card>
      <CardContent className="flex items-center justify-between p-4">
        <div>
          <div className="text-xs font-medium text-[#94A3B8]">{label}</div>
          <div className="mt-1 text-2xl font-bold text-slate-100">{value.toLocaleString()}</div>
        </div>
        <div className={`rounded-lg bg-slate-800/80 p-2.5 ${accent}`}>
          <Icon className="h-5 w-5" />
        </div>
      </CardContent>
    </Card>
  );
}
