import React, { useCallback, useEffect, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { Globe2, Search, ShieldCheck } from "lucide-react";
import { Bar, BarChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { Badge } from "@/components/ui/Badge";
import { Button } from "@/components/ui/Button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/Card";
import { EmptyState } from "@/components/ui/EmptyState";
import { useSettings } from "@/hooks/useSettings";
import { useToast } from "@/hooks/useToast";
import { formatUtcOrLocal } from "@/lib/utils";
import { api } from "@/services/api";
import type { IpAnalysisDetail, TopIpStat, TopUserStat } from "@/types";

export function IpAnalysisPage() {
  const [searchParams, setSearchParams] = useSearchParams();
  const initialIp = searchParams.get("ip") || "";
  const [queryIp, setQueryIp] = useState(initialIp);
  const [uniqueCount, setUniqueCount] = useState(0);
  const [topIps, setTopIps] = useState<TopIpStat[]>([]);
  const [targetedUsers, setTargetedUsers] = useState<TopUserStat[]>([]);
  const [detail, setDetail] = useState<IpAnalysisDetail | null>(null);
  const [loadingDetail, setLoadingDetail] = useState(false);
  const { settings } = useSettings();
  const { notify } = useToast();

  const loadSummary = useCallback(async () => {
    try {
      const res = await api.listObservedIps(25);
      setUniqueCount(res.unique_source_ip_count);
      setTopIps(res.ips);
      setTargetedUsers(res.most_targeted_usernames);
    } catch (err) {
      notify(err instanceof Error ? err.message : "Failed to load IP summary", "error");
    }
  }, [notify]);

  const inspectIp = useCallback(
    async (ip: string, checkRep = false) => {
      if (!ip.trim()) return;
      setLoadingDetail(true);
      try {
        const res = await api.inspectIp(ip.trim(), checkRep);
        setDetail(res);
        setSearchParams({ ip: res.ip_info.ip });
      } catch (err) {
        notify(err instanceof Error ? err.message : "Invalid IP address", "error");
      } finally {
        setLoadingDetail(false);
      }
    },
    [notify, setSearchParams]
  );

  useEffect(() => {
    loadSummary();
  }, [loadSummary]);

  useEffect(() => {
    if (initialIp) {
      inspectIp(initialIp, false);
    }
  }, [initialIp, inspectIp]);

  const handleLookupSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    inspectIp(queryIp, false);
  };

  return (
    <div className="space-y-6">
      <Card>
        <CardContent className="flex flex-wrap items-center justify-between gap-4 py-4">
          <div>
            <div className="text-xs text-[#94A3B8]">Unique Source IPs Observed</div>
            <div className="mt-0.5 text-2xl font-bold text-[#22D3EE]">{uniqueCount}</div>
          </div>

          <form onSubmit={handleLookupSubmit} className="flex flex-1 max-w-md items-center gap-2">
            <div className="relative flex-1">
              <Search className="absolute left-3 top-2.5 h-4 w-4 text-[#94A3B8]" />
              <input
                type="text"
                value={queryIp}
                onChange={(e) => setQueryIp(e.target.value)}
                placeholder="Validate & analyze IPv4/IPv6 address..."
                className="w-full rounded-md border border-slate-700 bg-[#0B0F19] py-2 pl-9 pr-3 font-mono text-sm text-slate-100"
              />
            </div>
            <Button type="submit" disabled={loadingDetail}>
              Inspect IP
            </Button>
          </form>
        </CardContent>
      </Card>

      {detail && (
        <Card>
          <CardHeader className="flex flex-wrap items-center justify-between gap-3">
            <div className="flex items-center gap-3">
              <Globe2 className="h-5 w-5 text-[#22D3EE]" />
              <CardTitle className="font-mono text-base">{detail.ip_info.ip}</CardTitle>
              <Badge value={`IPv${detail.ip_info.version}`} variant="neutral" />
              <Badge value={detail.ip_info.classification} />
            </div>
            {!detail.ip_info.is_private && !detail.ip_info.is_loopback && !detail.ip_info.is_reserved && (
              <Button
                size="sm"
                variant="secondary"
                onClick={() => inspectIp(detail.ip_info.ip, true)}
                disabled={loadingDetail}
              >
                <ShieldCheck className="h-3.5 w-3.5" />
                Optional External Reputation Check
              </Button>
            )}
          </CardHeader>
          <CardContent className="space-y-5">
            <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
              <div className="rounded-md border border-slate-800 bg-[#0B0F19] p-4 space-y-2 text-xs">
                <div className="font-semibold text-slate-200">Observed Log Behavior (Local Evidence)</div>
                <p className="text-[#94A3B8]">{detail.observed_behavior.summary}</p>
                <div className="grid grid-cols-3 gap-2 pt-2">
                  <div>
                    <div className="text-[#94A3B8]">Total Events</div>
                    <div className="font-mono text-sm font-bold text-slate-100">{detail.observed_behavior.total_events}</div>
                  </div>
                  <div>
                    <div className="text-[#94A3B8]">Failed</div>
                    <div className="font-mono text-sm font-bold text-red-400">{detail.observed_behavior.failed_events}</div>
                  </div>
                  <div>
                    <div className="text-[#94A3B8]">Succeeded</div>
                    <div className="font-mono text-sm font-bold text-emerald-400">{detail.observed_behavior.success_events}</div>
                  </div>
                </div>
                <div className="pt-1 text-[#94A3B8]">
                  First seen: {formatUtcOrLocal(detail.observed_behavior.first_seen, settings.local_timezone)} | Last seen:{" "}
                  {formatUtcOrLocal(detail.observed_behavior.last_seen, settings.local_timezone)}
                </div>
              </div>

              <div className="rounded-md border border-slate-800 bg-[#0B0F19] p-4 space-y-2 text-xs">
                <div className="font-semibold text-slate-200">External Reputation Status</div>
                <div className="flex items-center gap-2">
                  <span className="text-[#94A3B8]">Status:</span>
                  <span className="font-mono text-slate-100">{detail.external_reputation.status}</span>
                </div>
                {detail.external_reputation.details && (
                  <p className="text-[#94A3B8]">{detail.external_reputation.details}</p>
                )}
                {detail.external_reputation.status === "Checked" && (
                  <div className="grid grid-cols-2 gap-2 pt-1 font-mono">
                    <div>Abuse Score: {detail.external_reputation.abuse_confidence_score ?? "—"}%</div>
                    <div>Country: {detail.external_reputation.country_code || "—"}</div>
                    <div>ISP: {detail.external_reputation.isp || "—"}</div>
                    <div>Reports: {detail.external_reputation.total_reports ?? 0}</div>
                  </div>
                )}
              </div>
            </div>

            <div className="grid grid-cols-1 gap-5 lg:grid-cols-2">
              <div>
                <h4 className="mb-2 text-xs font-semibold text-slate-200">IP Activity Timeline</h4>
                {detail.activity_timeline.length === 0 ? (
                  <EmptyState title="No timeline activity" description="No timestamped events recorded for this IP." />
                ) : (
                  <ResponsiveContainer width="100%" height={200}>
                    <BarChart data={detail.activity_timeline.map((t) => ({ ...t, label: t.hour.slice(11, 16) }))}>
                      <CartesianGrid strokeDasharray="3 3" stroke="#1E293B" />
                      <XAxis dataKey="label" stroke="#94A3B8" fontSize={11} />
                      <YAxis stroke="#94A3B8" fontSize={11} allowDecimals={false} />
                      <Tooltip
                        contentStyle={{
                          backgroundColor: "#0F172A",
                          borderColor: "#334155",
                          fontSize: "12px",
                        }}
                      />
                      <Bar dataKey="failures" name="Failures" fill="#EF4444" />
                      <Bar dataKey="successes" name="Successes" fill="#10B981" />
                    </BarChart>
                  </ResponsiveContainer>
                )}
              </div>

              <div>
                <h4 className="mb-2 text-xs font-semibold text-slate-200">Targeted Usernames & Linked Alerts</h4>
                <div className="space-y-3">
                  {detail.targeted_usernames.length > 0 ? (
                    <div className="flex flex-wrap gap-2">
                      {detail.targeted_usernames.map((u) => (
                        <span
                          key={u.username}
                          className="rounded border border-slate-700 bg-[#0B0F19] px-2.5 py-1 font-mono text-xs text-slate-200"
                        >
                          {u.username} ({u.count})
                        </span>
                      ))}
                    </div>
                  ) : (
                    <p className="text-xs text-[#94A3B8]">No usernames associated with this IP.</p>
                  )}

                  {detail.associated_alerts.length > 0 && (
                    <div className="space-y-1.5 pt-2">
                      {detail.associated_alerts.map((al) => (
                        <Link
                          key={al.id}
                          to={`/investigations?alertId=${al.id}`}
                          className="flex items-center justify-between rounded border border-slate-800 bg-[#0B0F19] px-3 py-2 text-xs hover:border-[#22D3EE]"
                        >
                          <span className="font-medium text-slate-200">{al.rule_name}</span>
                          <div className="flex items-center gap-2">
                            <Badge value={al.severity} variant="severity" />
                            <Badge value={al.status} />
                          </div>
                        </Link>
                      ))}
                    </div>
                  )}
                </div>
              </div>
            </div>
          </CardContent>
        </Card>
      )}

      <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
        <Card>
          <CardHeader>
            <CardTitle>Observed Source IPs (Sorted by Failed Attempts)</CardTitle>
          </CardHeader>
          <CardContent>
            {topIps.length === 0 ? (
              <EmptyState title="No source IPs observed" description="Ingest authentication or web logs to analyze source IPs." />
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs">
                  <thead className="border-b border-slate-800 text-[#94A3B8]">
                    <tr>
                      <th className="py-2">IP Address</th>
                      <th className="py-2">Classification</th>
                      <th className="py-2 text-right">Failed</th>
                      <th className="py-2 text-right">Total</th>
                      <th className="py-2 text-right">Users</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800/70">
                    {topIps.map((ip) => (
                      <tr
                        key={ip.source_ip}
                        onClick={() => {
                          setQueryIp(ip.source_ip);
                          inspectIp(ip.source_ip, false);
                        }}
                        className="cursor-pointer hover:bg-slate-800/40"
                      >
                        <td className="py-2 font-mono text-[#22D3EE]">{ip.source_ip}</td>
                        <td className="py-2">
                          <Badge value={ip.classification} variant="neutral" />
                        </td>
                        <td className="py-2 text-right text-red-400">{ip.failed_events}</td>
                        <td className="py-2 text-right">{ip.total_events}</td>
                        <td className="py-2 text-right">{ip.distinct_users}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle>Most Targeted Usernames Across All IPs</CardTitle>
          </CardHeader>
          <CardContent>
            {targetedUsers.length === 0 ? (
              <EmptyState title="No usernames observed" description="Usernames appear once authentication logs are processed." />
            ) : (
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
                    {targetedUsers.map((u) => (
                      <tr key={u.username}>
                        <td className="py-2 font-mono text-slate-200">{u.username}</td>
                        <td className="py-2 text-right text-red-400">{u.failed_logins}</td>
                        <td className="py-2 text-right text-emerald-400">{u.successful_logins}</td>
                        <td className="py-2 text-right">{u.distinct_ips}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </CardContent>
        </Card>
      </div>
    </div>
  );
}
