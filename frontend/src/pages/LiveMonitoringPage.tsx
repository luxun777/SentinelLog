import React, { useCallback, useEffect, useState } from "react";
import { Play, Radio, Square, Terminal } from "lucide-react";
import { Badge } from "@/components/ui/Badge";
import { Button } from "@/components/ui/Button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/Card";
import { ConfirmDialog } from "@/components/ui/ConfirmDialog";
import { EmptyState } from "@/components/ui/EmptyState";
import { useSettings } from "@/hooks/useSettings";
import { useToast } from "@/hooks/useToast";
import { formatUtcOrLocal } from "@/lib/utils";
import { api, getWebSocketUrl } from "@/services/api";
import type { MonitoringStatusResponse } from "@/types";

interface LiveFeedItem {
  id: number;
  timestamp: string;
  source_ip: string | null;
  username: string | null;
  event_category: string;
  event_action: string;
  event_outcome: string;
  source_type: string;
}

export function LiveMonitoringPage() {
  const [filePath, setFilePath] = useState("");
  const [sourceType, setSourceType] = useState("auto");
  const [name, setName] = useState("");
  const [statusData, setStatusData] = useState<MonitoringStatusResponse | null>(null);
  const [liveFeed, setLiveFeed] = useState<LiveFeedItem[]>([]);
  const [stopTarget, setStopTarget] = useState<number | null>(null);
  const [submitting, setSubmitting] = useState(false);
  const { settings } = useSettings();
  const { notify } = useToast();

  const loadStatus = useCallback(async () => {
    try {
      const data = await api.getMonitoringStatus();
      setStatusData(data);
    } catch (err) {
      notify(err instanceof Error ? err.message : "Failed to fetch monitoring status", "error");
    }
  }, [notify]);

  useEffect(() => {
    loadStatus();
  }, [loadStatus]);

  useEffect(() => {
    const ws = new WebSocket(getWebSocketUrl());
    ws.onmessage = (evt) => {
      try {
        const msg = JSON.parse(evt.data);
        if (msg.type === "live_update") {
          loadStatus();
          if (Array.isArray(msg.events)) {
            setLiveFeed((prev) => [...msg.events.reverse(), ...prev].slice(0, 50));
          }
        } else if (msg.type === "monitoring_error") {
          loadStatus();
          notify(msg.error || "Monitoring error occurred", "error");
        }
      } catch {
        // ignore
      }
    };
    return () => ws.close();
  }, [loadStatus, notify]);

  const handleStart = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!filePath.trim()) return;
    setSubmitting(true);
    try {
      await api.startMonitoring({
        file_path: filePath.trim(),
        source_type: sourceType,
        name: name.trim() || undefined,
      });
      notify("Live log monitoring started.", "success");
      setFilePath("");
      setName("");
      await loadStatus();
    } catch (err) {
      notify(err instanceof Error ? err.message : "Failed to start monitoring", "error");
    } finally {
      setSubmitting(false);
    }
  };

  const confirmStop = async () => {
    if (stopTarget === null) return;
    const id = stopTarget;
    setStopTarget(null);
    try {
      await api.stopMonitoring(id);
      notify("Stopped monitoring source.", "info");
      await loadStatus();
    } catch (err) {
      notify(err instanceof Error ? err.message : "Failed to stop source", "error");
    }
  };

  return (
    <div className="space-y-6">
      <div className="grid grid-cols-1 gap-6 lg:grid-cols-3">
        <Card className="lg:col-span-2">
          <CardHeader>
            <CardTitle>Configure Local Log File Monitoring</CardTitle>
          </CardHeader>
          <CardContent>
            <form onSubmit={handleStart} className="space-y-4">
              <div>
                <label className="mb-1 block text-xs font-medium text-[#94A3B8]">
                  Approved Log File Path (must reside within an approved directory)
                </label>
                <input
                  type="text"
                  value={filePath}
                  onChange={(e) => setFilePath(e.target.value)}
                  placeholder="e.g. C:\Users\...\sample_logs\windows_security_export.json"
                  className="w-full rounded-md border border-slate-700 bg-[#0B0F19] px-3 py-2 font-mono text-sm text-slate-100 placeholder:text-slate-600"
                  required
                />
              </div>
              <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
                <div>
                  <label className="mb-1 block text-xs font-medium text-[#94A3B8]">Source Label (optional)</label>
                  <input
                    type="text"
                    value={name}
                    onChange={(e) => setName(e.target.value)}
                    placeholder="e.g. Local Windows Security Feed"
                    className="w-full rounded-md border border-slate-700 bg-[#0B0F19] px-3 py-2 text-sm text-slate-100"
                  />
                </div>
                <div>
                  <label className="mb-1 block text-xs font-medium text-[#94A3B8]">Log Format</label>
                  <select
                    value={sourceType}
                    onChange={(e) => setSourceType(e.target.value)}
                    className="w-full rounded-md border border-slate-700 bg-[#0B0F19] px-3 py-2 text-sm text-slate-100"
                  >
                    <option value="auto">Auto-detect</option>
                    <option value="linux_auth">Linux Auth / SSH</option>
                    <option value="apache_access">Apache Access</option>
                    <option value="nginx_access">Nginx Access</option>
                    <option value="windows_security">Windows Security (CSV/JSON)</option>
                  </select>
                </div>
              </div>
              <Button type="submit" disabled={submitting}>
                <Play className="h-4 w-4" />
                {submitting ? "Starting..." : "Start Monitoring File"}
              </Button>
            </form>

            {statusData?.allowed_directories && (
              <div className="mt-4 rounded-md border border-slate-800 bg-[#0B0F19] p-3 text-xs">
                <div className="font-semibold text-slate-300">Approved Monitoring Directories:</div>
                <ul className="mt-1 list-disc space-y-0.5 pl-4 font-mono text-[#94A3B8]">
                  {statusData.allowed_directories.map((dir) => (
                    <li key={dir}>{dir}</li>
                  ))}
                </ul>
              </div>
            )}
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle>Windows 11 Log Export Workflow</CardTitle>
          </CardHeader>
          <CardContent className="space-y-3 text-xs text-[#94A3B8]">
            <p>
              SentinelLog never silently modifies Windows Security settings or installs background services. To analyze
              local Windows Security logs, run the included PowerShell exporter:
            </p>
            <pre className="overflow-x-auto rounded-md border border-slate-800 bg-[#0B0F19] p-3 font-mono text-[11px] text-[#22D3EE]">
              .\scripts\export_windows_logs.ps1 -Format json -HoursBack 24
            </pre>
            <p>
              Then specify the generated <code className="text-slate-200">sample_logs\windows_security_export.json</code>{" "}
              path on the left to tail new exports automatically.
            </p>
          </CardContent>
        </Card>
      </div>

      {/* Configured Sources */}
      <Card>
        <CardHeader className="flex flex-row items-center justify-between">
          <CardTitle>Configured Monitored Sources ({statusData?.active_count ?? 0} Active)</CardTitle>
        </CardHeader>
        <CardContent>
          {!statusData?.sources.length ? (
            <EmptyState
              title="No live log sources configured"
              description="SentinelLog does not pretend to monitor logs automatically. Add an approved file path above to begin tailing."
            />
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead className="border-b border-slate-800 text-[#94A3B8]">
                  <tr>
                    <th className="py-2 pr-3">Name</th>
                    <th className="py-2 pr-3">File Path</th>
                    <th className="py-2 pr-3">Type</th>
                    <th className="py-2 pr-3">Status</th>
                    <th className="py-2 pr-3 text-right">Offset (Bytes)</th>
                    <th className="py-2 pr-3 text-right">Lines</th>
                    <th className="py-2 text-right">Action</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/70">
                  {statusData.sources.map((src) => (
                    <tr key={src.id}>
                      <td className="py-2.5 pr-3 font-medium text-slate-200">{src.name}</td>
                      <td className="py-2.5 pr-3 font-mono text-[11px] text-[#94A3B8]">{src.file_path}</td>
                      <td className="py-2.5 pr-3 font-mono text-slate-300">{src.source_type}</td>
                      <td className="py-2.5 pr-3">
                        <Badge value={src.status} />
                        {src.last_error && <div className="mt-1 text-[11px] text-red-400">{src.last_error}</div>}
                      </td>
                      <td className="py-2.5 pr-3 text-right font-mono">{src.last_offset}</td>
                      <td className="py-2.5 pr-3 text-right font-mono">{src.last_line_number}</td>
                      <td className="py-2.5 text-right">
                        {src.is_monitored ? (
                          <Button size="sm" variant="danger" onClick={() => setStopTarget(src.id)}>
                            <Square className="h-3 w-3" />
                            Stop
                          </Button>
                        ) : (
                          <span className="text-[#94A3B8]">Stopped</span>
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

      {/* Live WebSocket Event Stream */}
      <Card>
        <CardHeader className="flex flex-row items-center gap-2">
          <Radio className="h-4 w-4 text-[#22D3EE]" />
          <CardTitle>Live WebSocket Event Stream</CardTitle>
        </CardHeader>
        <CardContent>
          {liveFeed.length === 0 ? (
            <EmptyState
              title="Waiting for live events"
              description="Newly appended lines from active monitored files will stream here in real time via WebSockets."
            />
          ) : (
            <div className="space-y-2">
              {liveFeed.map((ev) => (
                <div
                  key={`${ev.id}-${ev.timestamp}`}
                  className="flex flex-wrap items-center justify-between gap-2 rounded-md border border-slate-800 bg-[#0B0F19] px-3 py-2 text-xs"
                >
                  <div className="flex items-center gap-2">
                    <Terminal className="h-3.5 w-3.5 text-[#22D3EE]" />
                    <span className="font-mono text-[#94A3B8]">{formatUtcOrLocal(ev.timestamp, settings.local_timezone)}</span>
                    <Badge value={ev.event_outcome} />
                    <span className="font-medium text-slate-200">{ev.event_action}</span>
                  </div>
                  <div className="flex items-center gap-3 font-mono text-[#94A3B8]">
                    <span>IP: {ev.source_ip || "—"}</span>
                    <span>User: {ev.username || "—"}</span>
                  </div>
                </div>
              ))}
            </div>
          )}
        </CardContent>
      </Card>

      <ConfirmDialog
        open={stopTarget !== null}
        title="Stop Live Monitoring"
        message="Stop tailing this log file? Already ingested events and alerts remain safely stored in SQLite."
        confirmLabel="Stop Monitoring"
        onConfirm={confirmStop}
        onCancel={() => setStopTarget(null)}
      />
    </div>
  );
}
