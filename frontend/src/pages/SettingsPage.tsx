import React, { useEffect, useState } from "react";
import { Save } from "lucide-react";
import { Button } from "@/components/ui/Button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/Card";
import { useSettings } from "@/hooks/useSettings";
import { useToast } from "@/hooks/useToast";
import { formatUtcOrLocal } from "@/lib/utils";
import { api } from "@/services/api";

export function SettingsPage() {
  const { settings, refreshSettings } = useSettings();
  const [timezone, setTimezone] = useState(settings.local_timezone);
  const [dirsText, setDirsText] = useState(settings.allowed_monitor_dirs.join("\n"));
  const [auditLogs, setAuditLogs] = useState<
    { id: number; action: string; entity_type: string; entity_id: string; actor: string; details: string | null; created_at: string }[]
  >([]);
  const { notify } = useToast();

  useEffect(() => {
    setTimezone(settings.local_timezone);
    setDirsText(settings.allowed_monitor_dirs.join("\n"));
  }, [settings]);

  useEffect(() => {
    api
      .listAuditLogs()
      .then(setAuditLogs)
      .catch(() => {});
  }, []);

  const handleSave = async (e: React.FormEvent) => {
    e.preventDefault();
    try {
      const dirs = dirsText
        .split("\n")
        .map((d) => d.trim())
        .filter(Boolean);
      await api.updateSettings({ local_timezone: timezone, allowed_monitor_dirs: dirs });
      await refreshSettings();
      const updatedLogs = await api.listAuditLogs();
      setAuditLogs(updatedLogs);
      notify("Settings updated.", "success");
    } catch (err) {
      notify(err instanceof Error ? err.message : "Failed to save settings", "error");
    }
  };

  return (
    <div className="space-y-6">
      <Card>
        <CardHeader>
          <CardTitle>Application & Security Settings</CardTitle>
        </CardHeader>
        <CardContent>
          <form onSubmit={handleSave} className="space-y-4 max-w-2xl">
            <div>
              <label className="mb-1 block text-xs text-[#94A3B8]">Display Timezone (Events stored in UTC internally)</label>
              <select
                value={timezone}
                onChange={(e) => setTimezone(e.target.value)}
                className="w-full rounded-md border border-slate-700 bg-[#0B0F19] px-3 py-2 text-sm text-slate-100"
              >
                <option value="UTC">UTC</option>
                <option value="Asia/Kolkata">Asia/Kolkata (IST)</option>
                <option value="America/New_York">America/New_York (EST/EDT)</option>
                <option value="America/Los_Angeles">America/Los_Angeles (PST/PDT)</option>
                <option value="Europe/London">Europe/London (GMT/BST)</option>
              </select>
            </div>

            <div>
              <label className="mb-1 block text-xs text-[#94A3B8]">
                Additional Approved Live-Monitoring Directories (one absolute path per line)
              </label>
              <textarea
                rows={3}
                value={dirsText}
                onChange={(e) => setDirsText(e.target.value)}
                placeholder="C:\Logs\Exported"
                className="w-full rounded-md border border-slate-700 bg-[#0B0F19] px-3 py-2 font-mono text-xs text-slate-100"
              />
              <div className="mt-1 text-[11px] text-[#94A3B8]">
                Currently approved: {settings.effective_monitor_dirs.join(", ")}
              </div>
            </div>

            <div className="rounded-md border border-slate-800 bg-[#0B0F19] p-3 text-xs text-[#94A3B8]">
              External IP Reputation API (AbuseIPDB):{" "}
              <span className="font-semibold text-slate-200">
                {settings.external_reputation_configured ? "Configured via environment variable" : "Not configured (offline mode)"}
              </span>
            </div>

            <Button type="submit">
              <Save className="h-4 w-4" />
              Save Settings
            </Button>
          </form>
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle>System Audit Log</CardTitle>
        </CardHeader>
        <CardContent>
          {auditLogs.length === 0 ? (
            <p className="text-xs text-[#94A3B8]">No audit entries recorded yet.</p>
          ) : (
            <div className="max-h-72 overflow-y-auto">
              <table className="w-full text-left text-xs">
                <thead className="border-b border-slate-800 text-[#94A3B8]">
                  <tr>
                    <th className="py-2 pr-3">Timestamp</th>
                    <th className="py-2 pr-3">Action</th>
                    <th className="py-2 pr-3">Actor</th>
                    <th className="py-2">Details</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/70">
                  {auditLogs.map((log) => (
                    <tr key={log.id}>
                      <td className="py-2 pr-3 font-mono text-[#94A3B8]">
                        {formatUtcOrLocal(log.created_at, settings.local_timezone)}
                      </td>
                      <td className="py-2 pr-3 font-mono text-[#22D3EE]">{log.action}</td>
                      <td className="py-2 pr-3 text-slate-200">{log.actor}</td>
                      <td className="py-2 text-slate-300">{log.details}</td>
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
