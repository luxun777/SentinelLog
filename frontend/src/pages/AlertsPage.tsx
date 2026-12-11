import { useCallback, useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { ChevronLeft, ChevronRight, ExternalLink, RefreshCw, Search } from "lucide-react";
import { Badge } from "@/components/ui/Badge";
import { Button } from "@/components/ui/Button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/Card";
import { EmptyState } from "@/components/ui/EmptyState";
import { useSettings } from "@/hooks/useSettings";
import { useToast } from "@/hooks/useToast";
import { formatUtcOrLocal } from "@/lib/utils";
import { api } from "@/services/api";
import type { AlertStatus, DetectionAlert } from "@/types";

const PAGE_SIZE = 25;

export function AlertsPage() {
  const [severity, setSeverity] = useState("");
  const [rule, setRule] = useState("");
  const [status, setStatus] = useState("");
  const [search, setSearch] = useState("");
  const [page, setPage] = useState(1);
  const [alerts, setAlerts] = useState<DetectionAlert[]>([]);
  const [total, setTotal] = useState(0);
  const [loading, setLoading] = useState(true);
  const { settings } = useSettings();
  const { notify } = useToast();

  const loadAlerts = useCallback(async () => {
    setLoading(true);
    try {
      const res = await api.listAlerts({
        severity: severity || undefined,
        rule: rule.trim() || undefined,
        status: status || undefined,
        search: search.trim() || undefined,
        page,
        page_size: PAGE_SIZE,
      });
      setAlerts(res.items);
      setTotal(res.total);
    } catch (err) {
      notify(err instanceof Error ? err.message : "Failed to load alerts", "error");
    } finally {
      setLoading(false);
    }
  }, [severity, rule, status, search, page, notify]);

  useEffect(() => {
    loadAlerts();
  }, [loadAlerts]);

  const handleStatusChange = async (alertId: number, newStatus: AlertStatus) => {
    try {
      await api.updateAlert(alertId, { status: newStatus });
      notify(`Alert #${alertId} marked as ${newStatus}.`, "success");
      await loadAlerts();
    } catch (err) {
      notify(err instanceof Error ? err.message : "Failed to update alert status", "error");
    }
  };

  const resetFilters = () => {
    setSeverity("");
    setRule("");
    setStatus("");
    setSearch("");
    setPage(1);
  };

  const totalPages = Math.max(1, Math.ceil(total / PAGE_SIZE));

  return (
    <div className="space-y-5">
      <Card>
        <CardContent className="grid grid-cols-1 gap-3 py-4 sm:grid-cols-2 lg:grid-cols-5">
          <div>
            <label className="mb-1 block text-xs text-[#94A3B8]">Search IP or Username</label>
            <div className="relative">
              <Search className="absolute left-2.5 top-2.5 h-4 w-4 text-[#94A3B8]" />
              <input
                type="text"
                value={search}
                onChange={(e) => {
                  setPage(1);
                  setSearch(e.target.value);
                }}
                placeholder="IP, username, description..."
                className="w-full rounded-md border border-slate-700 bg-[#0B0F19] py-1.5 pl-8 pr-3 text-sm text-slate-100"
              />
            </div>
          </div>

          <div>
            <label className="mb-1 block text-xs text-[#94A3B8]">Severity</label>
            <select
              value={severity}
              onChange={(e) => {
                setPage(1);
                setSeverity(e.target.value);
              }}
              className="w-full rounded-md border border-slate-700 bg-[#0B0F19] px-3 py-1.5 text-sm text-slate-100"
            >
              <option value="">All Severities</option>
              <option value="Critical">Critical</option>
              <option value="High">High</option>
              <option value="Medium">Medium</option>
              <option value="Low">Low</option>
            </select>
          </div>

          <div>
            <label className="mb-1 block text-xs text-[#94A3B8]">Detection Rule</label>
            <input
              type="text"
              value={rule}
              onChange={(e) => {
                setPage(1);
                setRule(e.target.value);
              }}
              placeholder="e.g. Brute-Force"
              className="w-full rounded-md border border-slate-700 bg-[#0B0F19] px-3 py-1.5 text-sm text-slate-100"
            />
          </div>

          <div>
            <label className="mb-1 block text-xs text-[#94A3B8]">Workflow Status</label>
            <select
              value={status}
              onChange={(e) => {
                setPage(1);
                setStatus(e.target.value);
              }}
              className="w-full rounded-md border border-slate-700 bg-[#0B0F19] px-3 py-1.5 text-sm text-slate-100"
            >
              <option value="">All Statuses</option>
              <option value="New">New</option>
              <option value="Investigating">Investigating</option>
              <option value="Resolved">Resolved</option>
              <option value="False Positive">False Positive</option>
            </select>
          </div>

          <div className="flex items-end gap-2">
            <Button size="sm" onClick={loadAlerts} disabled={loading}>
              <RefreshCw className={`h-3.5 w-3.5 ${loading ? "animate-spin" : ""}`} />
              Refresh
            </Button>
            <Button size="sm" variant="secondary" onClick={resetFilters}>
              Reset
            </Button>
          </div>
        </CardContent>
      </Card>

      <Card>
        <CardHeader className="flex flex-row items-center justify-between">
          <CardTitle>Detection Alerts ({total})</CardTitle>
          {total > 0 && (
            <div className="flex items-center gap-2 text-xs text-[#94A3B8]">
              <span>
                Page {page} of {totalPages}
              </span>
              <Button size="sm" variant="secondary" disabled={page <= 1} onClick={() => setPage((p) => p - 1)}>
                <ChevronLeft className="h-3.5 w-3.5" />
              </Button>
              <Button
                size="sm"
                variant="secondary"
                disabled={page >= totalPages}
                onClick={() => setPage((p) => p + 1)}
              >
                <ChevronRight className="h-3.5 w-3.5" />
              </Button>
            </div>
          )}
        </CardHeader>
        <CardContent>
          {loading ? (
            <div className="py-8 text-center text-sm text-[#94A3B8]">Loading detection alerts...</div>
          ) : alerts.length === 0 ? (
            <EmptyState
              title="No detection alerts"
              description="Alerts are created strictly from rule-matched evidence in ingested logs."
            />
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead className="border-b border-slate-800 text-[#94A3B8]">
                  <tr>
                    <th className="py-2 pr-3">ID</th>
                    <th className="py-2 pr-3">Severity</th>
                    <th className="py-2 pr-3">Rule</th>
                    <th className="py-2 pr-3">Source IP</th>
                    <th className="py-2 pr-3">Affected Account</th>
                    <th className="py-2 pr-3 text-right">Evidence</th>
                    <th className="py-2 pr-3">Last Seen</th>
                    <th className="py-2 pr-3">Status</th>
                    <th className="py-2 text-right">Investigate</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/70">
                  {alerts.map((a) => (
                    <tr key={a.id} className="hover:bg-slate-800/40">
                      <td className="py-2.5 pr-3 font-mono text-[#94A3B8]">#{a.id}</td>
                      <td className="py-2.5 pr-3">
                        <Badge value={a.severity} variant="severity" />
                      </td>
                      <td className="py-2.5 pr-3">
                        <div className="font-medium text-slate-100">{a.rule_name}</div>
                        <div className="max-w-md truncate text-[11px] text-[#94A3B8]">{a.description}</div>
                      </td>
                      <td className="py-2.5 pr-3 font-mono text-[#22D3EE]">{a.source_ip || "—"}</td>
                      <td className="py-2.5 pr-3 font-mono text-slate-200">{a.affected_username || "—"}</td>
                      <td className="py-2.5 pr-3 text-right font-mono text-slate-200">
                        {a.evidence_event_ids.length} events
                      </td>
                      <td className="py-2.5 pr-3 whitespace-nowrap font-mono text-[#94A3B8]">
                        {formatUtcOrLocal(a.last_seen, settings.local_timezone)}
                      </td>
                      <td className="py-2.5 pr-3">
                        <select
                          value={a.status}
                          onChange={(e) => handleStatusChange(a.id, e.target.value as AlertStatus)}
                          className="rounded border border-slate-700 bg-[#0B0F19] px-2 py-1 text-xs text-slate-100"
                        >
                          <option value="New">New</option>
                          <option value="Investigating">Investigating</option>
                          <option value="Resolved">Resolved</option>
                          <option value="False Positive">False Positive</option>
                        </select>
                      </td>
                      <td className="py-2.5 text-right">
                        <Link to={`/investigations?alertId=${a.id}`}>
                          <Button size="sm" variant="secondary">
                            Open <ExternalLink className="h-3 w-3" />
                          </Button>
                        </Link>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </CardContent>
      </Card>
    </div>
  );
}
