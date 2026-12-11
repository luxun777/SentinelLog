import React, { useCallback, useEffect, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { MessageSquarePlus, Network, ShieldAlert } from "lucide-react";
import { Bar, BarChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { Badge } from "@/components/ui/Badge";
import { Button } from "@/components/ui/Button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/Card";
import { ConfirmDialog } from "@/components/ui/ConfirmDialog";
import { EmptyState } from "@/components/ui/EmptyState";
import { useSettings } from "@/hooks/useSettings";
import { useToast } from "@/hooks/useToast";
import { formatUtcOrLocal } from "@/lib/utils";
import { api } from "@/services/api";
import type { AlertStatus, DetectionAlert, IpAnalysisDetail, NormalizedEvent } from "@/types";

export function InvestigationsPage() {
  const [searchParams, setSearchParams] = useSearchParams();
  const alertIdParam = searchParams.get("alertId");
  const [alerts, setAlerts] = useState<DetectionAlert[]>([]);
  const [selectedId, setSelectedId] = useState<number | null>(alertIdParam ? Number(alertIdParam) : null);
  const [detail, setDetail] = useState<DetectionAlert | null>(null);
  const [ipDetail, setIpDetail] = useState<IpAnalysisDetail | null>(null);
  const [correlation, setCorrelation] = useState<{
    by_source_ip: Record<string, number>;
    by_username: Record<string, number>;
    related_events: NormalizedEvent[];
  } | null>(null);
  const [noteAuthor, setNoteAuthor] = useState("SOC Analyst");
  const [noteText, setNoteText] = useState("");
  const [pendingCloseStatus, setPendingCloseStatus] = useState<AlertStatus | null>(null);
  const { settings } = useSettings();
  const { notify } = useToast();

  const loadAlertList = useCallback(async () => {
    try {
      const res = await api.listAlerts({ page: 1, page_size: 50 });
      setAlerts(res.items);
      setSelectedId((prev) => prev ?? (res.items.length > 0 ? res.items[0].id : null));
    } catch (err) {
      notify(err instanceof Error ? err.message : "Failed to load alerts", "error");
    }
  }, [notify]);

  const loadDetail = useCallback(
    async (id: number) => {
      try {
        const [d, corr] = await Promise.all([api.getAlert(id), api.getAlertCorrelation(id)]);
        setDetail(d);
        setCorrelation(corr);
        if (d.source_ip && !d.source_ip.includes(",")) {
          api
            .inspectIp(d.source_ip, false)
            .then(setIpDetail)
            .catch(() => setIpDetail(null));
        } else {
          setIpDetail(null);
        }
      } catch (err) {
        notify(err instanceof Error ? err.message : "Failed to load alert investigation details", "error");
      }
    },
    [notify]
  );

  useEffect(() => {
    loadAlertList();
  }, [loadAlertList]);

  useEffect(() => {
    if (selectedId) {
      setSearchParams({ alertId: String(selectedId) });
      loadDetail(selectedId);
    }
  }, [selectedId, loadDetail, setSearchParams]);

  const applyStatus = async (status: AlertStatus) => {
    if (!detail) return;
    try {
      await api.updateAlert(detail.id, { status });
      notify(`Updated investigation status to ${status}.`, "success");
      await loadDetail(detail.id);
      await loadAlertList();
    } catch (err) {
      notify(err instanceof Error ? err.message : "Failed to update status", "error");
    }
  };

  const handleStatusClick = (status: AlertStatus) => {
    if (status === "Resolved" || status === "False Positive") {
      setPendingCloseStatus(status);
    } else {
      applyStatus(status);
    }
  };

  const handleAddNote = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!detail || !noteText.trim()) return;
    try {
      await api.addAlertNote(detail.id, noteAuthor.trim() || "SOC Analyst", noteText.trim());
      setNoteText("");
      notify("Analyst note recorded.", "success");
      await loadDetail(detail.id);
    } catch (err) {
      notify(err instanceof Error ? err.message : "Failed to save note", "error");
    }
  };

  const timelineChartData = (() => {
    if (!detail?.evidence_events?.length) return [];
    const buckets: Record<string, { minute: string; failures: number; successes: number }> = {};
    for (const ev of detail.evidence_events) {
      const minute = ev.timestamp.slice(11, 16);
      if (!buckets[minute]) {
        buckets[minute] = { minute, failures: 0, successes: 0 };
      }
      if (ev.event_outcome === "failure") buckets[minute].failures += 1;
      else if (ev.event_outcome === "success") buckets[minute].successes += 1;
    }
    return Object.values(buckets);
  })();

  return (
    <div className="grid grid-cols-1 gap-6 lg:grid-cols-4">
      <Card className="lg:col-span-1">
        <CardHeader>
          <CardTitle>Alert Queue ({alerts.length})</CardTitle>
        </CardHeader>
        <CardContent className="max-h-[75vh] space-y-2 overflow-y-auto p-3">
          {alerts.length === 0 ? (
            <EmptyState title="No alerts" description="Ingest logs to trigger detections for investigation." />
          ) : (
            alerts.map((a) => (
              <button
                key={a.id}
                onClick={() => setSelectedId(a.id)}
                className={`w-full rounded-md border p-3 text-left text-xs transition-colors ${
                  selectedId === a.id
                    ? "border-[#22D3EE] bg-cyan-500/10"
                    : "border-slate-800 bg-[#0B0F19] hover:border-slate-700"
                }`}
              >
                <div className="flex items-center justify-between gap-2">
                  <Badge value={a.severity} variant="severity" />
                  <Badge value={a.status} />
                </div>
                <div className="mt-2 font-semibold text-slate-100">{a.rule_name}</div>
                <div className="mt-1 font-mono text-[11px] text-[#94A3B8]">
                  {a.source_ip || "No IP"} • {a.affected_username || "No user"}
                </div>
              </button>
            ))
          )}
        </CardContent>
      </Card>

      <div className="space-y-6 lg:col-span-3">
        {!detail ? (
          <EmptyState
            title="Select an alert to investigate"
            description="Choose an alert from the queue to inspect supporting raw evidence, correlation, and analyst notes."
          />
        ) : (
          <>
            <Card>
              <CardHeader className="flex flex-wrap items-center justify-between gap-3">
                <div className="flex items-center gap-3">
                  <ShieldAlert className="h-5 w-5 text-[#22D3EE]" />
                  <div>
                    <CardTitle className="text-base">
                      Alert #{detail.id}: {detail.rule_name}
                    </CardTitle>
                    <div className="font-mono text-[11px] text-[#94A3B8]">UID: {detail.alert_uid}</div>
                  </div>
                </div>
                <div className="flex flex-wrap items-center gap-2">
                  <Badge value={detail.severity} variant="severity" />
                  <Badge value={detail.status} />
                </div>
              </CardHeader>
              <CardContent className="space-y-4 text-xs">
                <div className="rounded-md border border-slate-800 bg-[#0B0F19] p-3.5">
                  <div className="font-semibold text-slate-200">Detection Explanation</div>
                  <p className="mt-1 text-slate-300">{detail.description}</p>
                  {detail.rule_description && (
                    <p className="mt-1.5 text-[#94A3B8]">Rule logic: {detail.rule_description}</p>
                  )}
                </div>

                <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
                  <InfoBox
                    label="Source IP"
                    value={
                      detail.source_ip ? (
                        <div className="flex flex-wrap items-center gap-1.5">
                          <Link
                            to={`/ip-analysis?ip=${encodeURIComponent(detail.source_ip)}`}
                            className="text-[#22D3EE] hover:underline"
                          >
                            {detail.source_ip}
                          </Link>
                          {ipDetail && <Badge value={ipDetail.ip_info.classification} variant="neutral" />}
                        </div>
                      ) : (
                        "—"
                      )
                    }
                  />
                  <InfoBox label="Affected Account" value={detail.affected_username || "—"} />
                  <InfoBox label="First Seen" value={formatUtcOrLocal(detail.first_seen, settings.local_timezone)} />
                  <InfoBox label="Last Seen" value={formatUtcOrLocal(detail.last_seen, settings.local_timezone)} />
                </div>

                <div className="flex flex-wrap items-center gap-2 pt-1">
                  <span className="text-[#94A3B8]">Workflow Transition:</span>
                  {(["New", "Investigating", "Resolved", "False Positive"] as AlertStatus[]).map((st) => (
                    <Button
                      key={st}
                      size="sm"
                      variant={detail.status === st ? "primary" : "secondary"}
                      onClick={() => handleStatusClick(st)}
                    >
                      {st}
                    </Button>
                  ))}
                </div>
              </CardContent>
            </Card>

            {timelineChartData.length > 0 && (
              <Card>
                <CardHeader>
                  <CardTitle>Authentication / Evidence Timeline</CardTitle>
                </CardHeader>
                <CardContent>
                  <ResponsiveContainer width="100%" height={180}>
                    <BarChart data={timelineChartData}>
                      <CartesianGrid strokeDasharray="3 3" stroke="#1E293B" />
                      <XAxis dataKey="minute" stroke="#94A3B8" fontSize={11} />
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
                </CardContent>
              </Card>
            )}

            <Card>
              <CardHeader>
                <CardTitle>Supporting Evidence Logs ({detail.evidence_events?.length ?? 0} Events)</CardTitle>
              </CardHeader>
              <CardContent className="max-h-80 space-y-2 overflow-y-auto">
                {detail.evidence_events?.map((ev) => (
                  <div key={ev.id} className="rounded-md border border-slate-800 bg-[#0B0F19] p-3 text-xs">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="flex items-center gap-2">
                        <span className="font-mono text-[#22D3EE]">#{ev.id}</span>
                        <span className="font-mono text-[#94A3B8]">
                          {formatUtcOrLocal(ev.timestamp, settings.local_timezone)}
                        </span>
                        <Badge value={ev.event_outcome} />
                        <span className="font-medium text-slate-200">{ev.event_action}</span>
                      </div>
                      <span className="font-mono text-[#94A3B8]">
                        {ev.source_ip || "—"} • {ev.username || "—"}
                      </span>
                    </div>
                    <pre className="mt-2 overflow-x-auto whitespace-pre-wrap font-mono text-[11px] text-slate-300">
                      {ev.raw_log}
                    </pre>
                  </div>
                ))}
              </CardContent>
            </Card>

            {correlation && (
              <Card>
                <CardHeader className="flex flex-row items-center gap-2">
                  <Network className="h-4 w-4 text-[#22D3EE]" />
                  <CardTitle>Event Correlation (Grouped by Source IP & Username)</CardTitle>
                </CardHeader>
                <CardContent className="grid grid-cols-1 gap-4 text-xs md:grid-cols-2">
                  <div className="rounded-md border border-slate-800 bg-[#0B0F19] p-3">
                    <div className="mb-2 font-semibold text-slate-200">Correlated Source IPs</div>
                    {Object.keys(correlation.by_source_ip).length === 0 ? (
                      <span className="text-[#94A3B8]">None</span>
                    ) : (
                      <div className="space-y-1">
                        {Object.entries(correlation.by_source_ip).map(([ip, cnt]) => (
                          <div key={ip} className="flex justify-between font-mono">
                            <span className="text-[#22D3EE]">{ip}</span>
                            <span>{cnt} events</span>
                          </div>
                        ))}
                      </div>
                    )}
                  </div>
                  <div className="rounded-md border border-slate-800 bg-[#0B0F19] p-3">
                    <div className="mb-2 font-semibold text-slate-200">Correlated Usernames</div>
                    {Object.keys(correlation.by_username).length === 0 ? (
                      <span className="text-[#94A3B8]">None</span>
                    ) : (
                      <div className="space-y-1">
                        {Object.entries(correlation.by_username).map(([user, cnt]) => (
                          <div key={user} className="flex justify-between font-mono">
                            <span className="text-slate-200">{user}</span>
                            <span>{cnt} events</span>
                          </div>
                        ))}
                      </div>
                    )}
                  </div>
                </CardContent>
              </Card>
            )}

            <Card>
              <CardHeader className="flex flex-row items-center gap-2">
                <MessageSquarePlus className="h-4 w-4 text-[#22D3EE]" />
                <CardTitle>Analyst Investigation Notes</CardTitle>
              </CardHeader>
              <CardContent className="space-y-4">
                <form onSubmit={handleAddNote} className="space-y-3">
                  <div className="flex flex-wrap gap-3">
                    <input
                      type="text"
                      value={noteAuthor}
                      onChange={(e) => setNoteAuthor(e.target.value)}
                      placeholder="Analyst Name"
                      className="w-48 rounded-md border border-slate-700 bg-[#0B0F19] px-3 py-1.5 text-sm text-slate-100"
                    />
                    <input
                      type="text"
                      value={noteText}
                      onChange={(e) => setNoteText(e.target.value)}
                      placeholder="Record triage findings, containment actions, or evidence notes..."
                      className="flex-1 rounded-md border border-slate-700 bg-[#0B0F19] px-3 py-1.5 text-sm text-slate-100"
                      required
                    />
                    <Button type="submit" size="sm">
                      Add Note
                    </Button>
                  </div>
                </form>

                {detail.notes && detail.notes.length > 0 ? (
                  <div className="space-y-2">
                    {detail.notes.map((n) => (
                      <div key={n.id} className="rounded-md border border-slate-800 bg-[#0B0F19] p-3 text-xs">
                        <div className="flex items-center justify-between text-[#94A3B8]">
                          <span className="font-semibold text-slate-200">{n.author}</span>
                          <span className="font-mono">{formatUtcOrLocal(n.created_at, settings.local_timezone)}</span>
                        </div>
                        <p className="mt-1.5 text-slate-300">{n.note}</p>
                      </div>
                    ))}
                  </div>
                ) : (
                  <p className="text-xs text-[#94A3B8]">No analyst notes recorded yet for this alert.</p>
                )}
              </CardContent>
            </Card>
          </>
        )}
      </div>

      <ConfirmDialog
        open={pendingCloseStatus !== null}
        title={`Mark Alert as ${pendingCloseStatus}`}
        message={`Are you sure you want to close Alert #${detail?.id} as '${pendingCloseStatus}'? All original evidence events and notes remain preserved in the database.`}
        confirmLabel={`Confirm ${pendingCloseStatus}`}
        onConfirm={() => {
          if (pendingCloseStatus) applyStatus(pendingCloseStatus);
          setPendingCloseStatus(null);
        }}
        onCancel={() => setPendingCloseStatus(null)}
      />
    </div>
  );
}

function InfoBox({ label, value }: { label: string; value: React.ReactNode }) {
  return (
    <div className="rounded-md border border-slate-800 bg-[#0B0F19] p-2.5">
      <div className="text-[10px] uppercase tracking-wider text-[#94A3B8]">{label}</div>
      <div className="mt-1 font-mono text-xs text-slate-100">{value}</div>
    </div>
  );
}
