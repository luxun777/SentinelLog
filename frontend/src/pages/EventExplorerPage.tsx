import { useCallback, useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { ChevronLeft, ChevronRight, Download, Search, X } from "lucide-react";
import { Badge } from "@/components/ui/Badge";
import { Button } from "@/components/ui/Button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/Card";
import { EmptyState } from "@/components/ui/EmptyState";
import { useSettings } from "@/hooks/useSettings";
import { useToast } from "@/hooks/useToast";
import { formatUtcOrLocal, toIsoOrUndefined } from "@/lib/utils";
import { api } from "@/services/api";
import type { EventListResponse, NormalizedEvent } from "@/types";

export function EventExplorerPage() {
  const [search, setSearch] = useState("");
  const [sourceIp, setSourceIp] = useState("");
  const [username, setUsername] = useState("");
  const [category, setCategory] = useState("");
  const [outcome, setOutcome] = useState("");
  const [sourceType, setSourceType] = useState("");
  const [sortOrder, setSortOrder] = useState<"desc" | "asc">("desc");
  const [startDate, setStartDate] = useState("");
  const [endDate, setEndDate] = useState("");
  const [page, setPage] = useState(1);

  const [data, setData] = useState<EventListResponse | null>(null);
  const [selectedEvent, setSelectedEvent] = useState<NormalizedEvent | null>(null);
  const [loading, setLoading] = useState(true);
  const { settings } = useSettings();
  const { notify } = useToast();

  const filterParams = {
    search: search.trim() || undefined,
    source_ip: sourceIp.trim() || undefined,
    username: username.trim() || undefined,
    category: category || undefined,
    outcome: outcome || undefined,
    source_type: sourceType || undefined,
    sort_order: sortOrder,
    start_date: toIsoOrUndefined(startDate),
    end_date: toIsoOrUndefined(endDate),
  };

  const loadEvents = useCallback(async () => {
    setLoading(true);
    try {
      const res = await api.listEvents({ ...filterParams, page, page_size: 25 });
      setData(res);
    } catch (err) {
      notify(err instanceof Error ? err.message : "Failed to load events", "error");
    } finally {
      setLoading(false);
    }
  }, [page, search, sourceIp, username, category, outcome, sourceType, sortOrder, startDate, endDate, notify]);

  const resetFilters = () => {
    setSearch("");
    setSourceIp("");
    setUsername("");
    setCategory("");
    setOutcome("");
    setSourceType("");
    setSortOrder("desc");
    setStartDate("");
    setEndDate("");
    setPage(1);
  };

  useEffect(() => {
    loadEvents();
  }, [loadEvents]);

  return (
    <div className="space-y-5">
      <Card>
        <CardContent className="grid grid-cols-1 gap-3 py-4 sm:grid-cols-2 lg:grid-cols-4 xl:grid-cols-7">
          <div className="xl:col-span-2">
            <label className="mb-1 block text-xs text-[#94A3B8]">Search</label>
            <div className="relative">
              <Search className="absolute left-2.5 top-2.5 h-4 w-4 text-[#94A3B8]" />
              <input
                type="text"
                value={search}
                onChange={(e) => {
                  setPage(1);
                  setSearch(e.target.value);
                }}
                placeholder="IP, user, action, URL..."
                className="w-full rounded-md border border-slate-700 bg-[#0B0F19] py-1.5 pl-8 pr-3 text-sm text-slate-100"
              />
            </div>
          </div>

          <div>
            <label className="mb-1 block text-xs text-[#94A3B8]">IP Address</label>
            <input
              type="text"
              value={sourceIp}
              onChange={(e) => {
                setPage(1);
                setSourceIp(e.target.value);
              }}
              placeholder="Filter IP"
              className="w-full rounded-md border border-slate-700 bg-[#0B0F19] px-3 py-1.5 text-sm text-slate-100"
            />
          </div>

          <div>
            <label className="mb-1 block text-xs text-[#94A3B8]">Username</label>
            <input
              type="text"
              value={username}
              onChange={(e) => {
                setPage(1);
                setUsername(e.target.value);
              }}
              placeholder="Filter user"
              className="w-full rounded-md border border-slate-700 bg-[#0B0F19] px-3 py-1.5 text-sm text-slate-100"
            />
          </div>

          <div>
            <label className="mb-1 block text-xs text-[#94A3B8]">Category</label>
            <select
              value={category}
              onChange={(e) => {
                setPage(1);
                setCategory(e.target.value);
              }}
              className="w-full rounded-md border border-slate-700 bg-[#0B0F19] px-3 py-1.5 text-sm text-slate-100"
            >
              <option value="">All</option>
              <option value="authentication">Authentication</option>
              <option value="web">Web</option>
              <option value="account_management">Account Mgmt</option>
              <option value="privilege">Privilege</option>
              <option value="process">Process</option>
              <option value="service">Service</option>
            </select>
          </div>

          <div>
            <label className="mb-1 block text-xs text-[#94A3B8]">Outcome</label>
            <select
              value={outcome}
              onChange={(e) => {
                setPage(1);
                setOutcome(e.target.value);
              }}
              className="w-full rounded-md border border-slate-700 bg-[#0B0F19] px-3 py-1.5 text-sm text-slate-100"
            >
              <option value="">All</option>
              <option value="success">Success</option>
              <option value="failure">Failure</option>
              <option value="unknown">Unknown</option>
            </select>
          </div>

          <div>
            <label className="mb-1 block text-xs text-[#94A3B8]">Sort Timestamp</label>
            <select
              value={sortOrder}
              onChange={(e) => setSortOrder(e.target.value as "desc" | "asc")}
              className="w-full rounded-md border border-slate-700 bg-[#0B0F19] px-3 py-1.5 text-sm text-slate-100"
            >
              <option value="desc">Newest First</option>
              <option value="asc">Oldest First</option>
            </select>
          </div>

          <div className="sm:col-span-2 lg:col-span-4 xl:col-span-7 flex flex-wrap items-center justify-between gap-3 pt-1">
            <div className="flex flex-wrap items-center gap-2 text-xs">
              <select
                value={sourceType}
                onChange={(e) => {
                  setPage(1);
                  setSourceType(e.target.value);
                }}
                className="rounded border border-slate-700 bg-[#0B0F19] px-2.5 py-1 text-slate-200"
              >
                <option value="">All Log Sources</option>
                <option value="linux_auth">Linux Auth</option>
                <option value="apache_access">Apache Access</option>
                <option value="nginx_access">Nginx Access</option>
                <option value="windows_security">Windows Security</option>
              </select>
              <span className="text-[#94A3B8]">Date range:</span>
              <input
                type="datetime-local"
                value={startDate}
                onChange={(e) => {
                  setPage(1);
                  setStartDate(e.target.value);
                }}
                className="rounded border border-slate-700 bg-[#0B0F19] px-2 py-1 text-slate-200"
              />
              <span className="text-[#94A3B8]">to</span>
              <input
                type="datetime-local"
                value={endDate}
                onChange={(e) => {
                  setPage(1);
                  setEndDate(e.target.value);
                }}
                className="rounded border border-slate-700 bg-[#0B0F19] px-2 py-1 text-slate-200"
              />
              <Button size="sm" variant="secondary" onClick={resetFilters}>
                Reset
              </Button>
            </div>
            <div className="flex gap-2">
              <a href={api.getEventsExportUrl("csv", filterParams)} download>
                <Button size="sm" variant="secondary">
                  <Download className="h-3.5 w-3.5" />
                  Export CSV
                </Button>
              </a>
              <a href={api.getEventsExportUrl("json", filterParams)} download>
                <Button size="sm" variant="secondary">
                  <Download className="h-3.5 w-3.5" />
                  Export JSON
                </Button>
              </a>
            </div>
          </div>
        </CardContent>
      </Card>

      <div className="grid grid-cols-1 gap-5 xl:grid-cols-3">
        <Card className={selectedEvent ? "xl:col-span-2" : "xl:col-span-3"}>
          <CardHeader className="flex flex-row items-center justify-between">
            <CardTitle>Normalized Events ({data?.total ?? 0})</CardTitle>
            {data && data.total > 0 && (
              <div className="flex items-center gap-2 text-xs text-[#94A3B8]">
                <span>
                  Page {data.page} of {data.total_pages}
                </span>
                <Button
                  size="sm"
                  variant="secondary"
                  disabled={page <= 1}
                  onClick={() => setPage((p) => Math.max(1, p - 1))}
                >
                  <ChevronLeft className="h-3.5 w-3.5" />
                </Button>
                <Button
                  size="sm"
                  variant="secondary"
                  disabled={page >= data.total_pages}
                  onClick={() => setPage((p) => p + 1)}
                >
                  <ChevronRight className="h-3.5 w-3.5" />
                </Button>
              </div>
            )}
          </CardHeader>
          <CardContent>
            {loading ? (
              <div className="py-8 text-center text-sm text-[#94A3B8]">Loading normalized events...</div>
            ) : !data || data.items.length === 0 ? (
              <EmptyState
                title="No matching events found"
                description="Adjust your filters or ingest log files to populate the Event Explorer."
              />
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs">
                  <thead className="border-b border-slate-800 text-[#94A3B8]">
                    <tr>
                      <th className="py-2 pr-3">Timestamp</th>
                      <th className="py-2 pr-3">Source</th>
                      <th className="py-2 pr-3">Category / Action</th>
                      <th className="py-2 pr-3">Outcome</th>
                      <th className="py-2 pr-3">Source IP</th>
                      <th className="py-2 pr-3">Username</th>
                      <th className="py-2">Alerts</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800/70">
                    {data.items.map((ev) => (
                      <tr
                        key={ev.id}
                        onClick={() => setSelectedEvent(ev)}
                        className={`cursor-pointer hover:bg-slate-800/50 ${
                          selectedEvent?.id === ev.id ? "bg-cyan-500/10" : ""
                        }`}
                      >
                        <td className="py-2.5 pr-3 whitespace-nowrap font-mono text-[#94A3B8]">
                          {formatUtcOrLocal(ev.timestamp, settings.local_timezone)}
                        </td>
                        <td className="py-2.5 pr-3 font-mono text-slate-300">{ev.source_type}</td>
                        <td className="py-2.5 pr-3">
                          <span className="text-slate-200">{ev.event_action}</span>
                          {ev.requested_url && (
                            <div className="max-w-xs truncate font-mono text-[11px] text-[#94A3B8]">
                              {ev.http_method} {ev.requested_url} ({ev.http_status})
                            </div>
                          )}
                        </td>
                        <td className="py-2.5 pr-3">
                          <Badge value={ev.event_outcome} />
                        </td>
                        <td className="py-2.5 pr-3 font-mono text-[#22D3EE]">{ev.source_ip || "—"}</td>
                        <td className="py-2.5 pr-3 font-mono text-slate-200">{ev.username || "—"}</td>
                        <td className="py-2.5">
                          {ev.associated_alert_ids.length > 0 ? (
                            <span className="rounded bg-orange-500/15 px-2 py-0.5 font-mono text-orange-300">
                              {ev.associated_alert_ids.length}
                            </span>
                          ) : (
                            "—"
                          )}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </CardContent>
        </Card>

        {selectedEvent && (
          <Card>
            <CardHeader className="flex flex-row items-center justify-between">
              <CardTitle>Event #{selectedEvent.id} Inspector</CardTitle>
              <button onClick={() => setSelectedEvent(null)} className="text-slate-400 hover:text-white">
                <X className="h-4 w-4" />
              </button>
            </CardHeader>
            <CardContent className="space-y-4 text-xs">
              <div className="grid grid-cols-2 gap-2 rounded-md border border-slate-800 bg-[#0B0F19] p-3">
                <Field label="Event UID" value={selectedEvent.event_uid} />
                <Field label="Parser Status" value={selectedEvent.parser_status} />
                <Field label="Category" value={selectedEvent.event_category} />
                <Field label="Action" value={selectedEvent.event_action} />
                <Field label="Outcome" value={selectedEvent.event_outcome} />
                <Field label="Source IP" value={selectedEvent.source_ip || "—"} />
                <Field label="Username" value={selectedEvent.username || "—"} />
                <Field label="Hostname" value={selectedEvent.hostname || "—"} />
                <Field label="Protocol" value={selectedEvent.protocol || "—"} />
                <Field
                  label="Win Event ID"
                  value={selectedEvent.windows_event_id ? String(selectedEvent.windows_event_id) : "—"}
                />
              </div>

              {selectedEvent.associated_alert_ids.length > 0 && (
                <div>
                  <div className="mb-1.5 font-semibold text-slate-200">Associated Alerts</div>
                  <div className="flex flex-wrap gap-2">
                    {selectedEvent.associated_alert_ids.map((aid) => (
                      <Link
                        key={aid}
                        to={`/investigations?alertId=${aid}`}
                        className="rounded border border-cyan-500/30 bg-cyan-500/10 px-2.5 py-1 font-mono text-[#22D3EE] hover:bg-cyan-500/20"
                      >
                        Alert #{aid}
                      </Link>
                    ))}
                  </div>
                </div>
              )}

              <div>
                <div className="mb-1.5 font-semibold text-slate-200">Raw Original Log</div>
                <pre className="max-h-40 overflow-auto whitespace-pre-wrap rounded-md border border-slate-800 bg-[#0B0F19] p-3 font-mono text-[11px] text-slate-300">
                  {selectedEvent.raw_log || "(No raw log stored)"}
                </pre>
              </div>

              {Object.keys(selectedEvent.extra_data).length > 0 && (
                <div>
                  <div className="mb-1.5 font-semibold text-slate-200">Normalized Metadata</div>
                  <pre className="max-h-44 overflow-auto rounded-md border border-slate-800 bg-[#0B0F19] p-3 font-mono text-[11px] text-[#94A3B8]">
                    {JSON.stringify(selectedEvent.extra_data, null, 2)}
                  </pre>
                </div>
              )}
            </CardContent>
          </Card>
        )}
      </div>
    </div>
  );
}

function Field({ label, value }: { label: string; value: string }) {
  return (
    <div>
      <div className="text-[10px] uppercase tracking-wider text-[#94A3B8]">{label}</div>
      <div className="mt-0.5 break-all font-mono text-slate-200">{value}</div>
    </div>
  );
}
