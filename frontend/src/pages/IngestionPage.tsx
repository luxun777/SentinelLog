import React, { useCallback, useEffect, useRef, useState } from "react";
import { AlertCircle, FileText, RefreshCw, RotateCcw, UploadCloud } from "lucide-react";
import { Badge } from "@/components/ui/Badge";
import { Button } from "@/components/ui/Button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/Card";
import { ConfirmDialog } from "@/components/ui/ConfirmDialog";
import { EmptyState } from "@/components/ui/EmptyState";
import { useSettings } from "@/hooks/useSettings";
import { useToast } from "@/hooks/useToast";
import { formatUtcOrLocal } from "@/lib/utils";
import { api } from "@/services/api";
import type { IngestionJob } from "@/types";

export function IngestionPage() {
  const [files, setFiles] = useState<File[]>([]);
  const [sourceType, setSourceType] = useState<string>("auto");
  const [uploading, setUploading] = useState(false);
  const [uploadProgress, setUploadProgress] = useState<number>(0);
  const [jobs, setJobs] = useState<IngestionJob[]>([]);
  const [selectedJob, setSelectedJob] = useState<IngestionJob | null>(null);
  const [reprocessTarget, setReprocessTarget] = useState<number | null>(null);
  const [loading, setLoading] = useState(true);
  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const { settings } = useSettings();
  const { notify } = useToast();

  const loadJobs = useCallback(async () => {
    setLoading(true);
    try {
      const list = await api.listJobs();
      setJobs(list);
    } catch (err) {
      notify(err instanceof Error ? err.message : "Failed to load ingestion jobs", "error");
    } finally {
      setLoading(false);
    }
  }, [notify]);

  useEffect(() => {
    loadJobs();
  }, [loadJobs]);

  const handleFileChange = (e: React.ChangeEvent<HTMLInputElement>) => {
    if (e.target.files) {
      setFiles(Array.from(e.target.files));
    }
  };

  const clearSelectedFiles = () => {
    setFiles([]);
    if (fileInputRef.current) {
      fileInputRef.current.value = "";
    }
  };

  const handleUpload = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!files.length) {
      notify("Select one or more log files first.", "error");
      return;
    }
    setUploading(true);
    setUploadProgress(0);
    try {
      const created = await api.uploadLogs(files, sourceType, (pct) => setUploadProgress(pct));
      const totalParsed = created.reduce((acc, j) => acc + j.parsed_events, 0);
      const totalAlerts = created.reduce((acc, j) => acc + j.alerts_generated, 0);
      notify(
        `Processed ${created.length} file(s): ${totalParsed} events parsed, ${totalAlerts} alert(s) triggered.`,
        "success"
      );
      clearSelectedFiles();
      await loadJobs();
      if (created.length > 0) {
        const detail = await api.getJob(created[0].id);
        setSelectedJob(detail);
      }
    } catch (err) {
      notify(err instanceof Error ? err.message : "Log upload failed", "error");
    } finally {
      setUploading(false);
      setUploadProgress(0);
    }
  };

  const inspectJob = async (jobId: number) => {
    try {
      const detail = await api.getJob(jobId);
      setSelectedJob(detail);
    } catch (err) {
      notify(err instanceof Error ? err.message : "Failed to inspect job", "error");
    }
  };

  const confirmReprocess = async () => {
    if (reprocessTarget === null) return;
    const jobId = reprocessTarget;
    setReprocessTarget(null);
    try {
      await api.reprocessJob(jobId);
      notify(`Reprocessed job #${jobId}.`, "success");
      await loadJobs();
      await inspectJob(jobId);
    } catch (err) {
      notify(err instanceof Error ? err.message : "Reprocessing failed", "error");
    }
  };

  return (
    <div className="space-y-6">
      <Card>
        <CardHeader>
          <CardTitle>Upload Security Logs</CardTitle>
        </CardHeader>
        <CardContent>
          <form onSubmit={handleUpload} className="space-y-4">
            <div className="grid grid-cols-1 gap-4 md:grid-cols-3">
              <div className="md:col-span-2">
                <label className="mb-1.5 block text-xs font-medium text-[#94A3B8]">
                  Log Files (.log, .txt, .csv, .json — max {settings.max_upload_mb} MB per file)
                </label>
                <label className="flex cursor-pointer flex-col items-center justify-center rounded-lg border border-dashed border-slate-700 bg-[#0B0F19] px-4 py-6 text-center hover:border-[#22D3EE]">
                  <UploadCloud className="mb-2 h-7 w-7 text-[#22D3EE]" />
                  <span className="text-sm text-slate-200">
                    {files.length
                      ? `${files.length} file(s) selected: ${files.map((f) => f.name).join(", ")}`
                      : "Click to select one or multiple log files"}
                  </span>
                  <span className="mt-1 text-xs text-[#94A3B8]">
                    Supports Linux auth.log/secure/SSH, Apache & Nginx access logs, Windows Security CSV/JSON
                  </span>
                  <input
                    ref={fileInputRef}
                    type="file"
                    multiple
                    accept=".log,.txt,.csv,.json"
                    onChange={handleFileChange}
                    className="hidden"
                  />
                </label>
              </div>

              <div className="flex flex-col justify-between space-y-3">
                <div>
                  <label className="mb-1.5 block text-xs font-medium text-[#94A3B8]">Log Source Format</label>
                  <select
                    value={sourceType}
                    onChange={(e) => setSourceType(e.target.value)}
                    className="w-full rounded-md border border-slate-700 bg-[#0B0F19] px-3 py-2 text-sm text-slate-100"
                  >
                    <option value="auto">Auto-detect format</option>
                    <option value="linux_auth">Linux Auth / SSH (/var/log/auth.log, secure)</option>
                    <option value="apache_access">Apache Access Log</option>
                    <option value="nginx_access">Nginx Access Log</option>
                    <option value="windows_security">Windows Security Event Log (CSV/JSON)</option>
                  </select>
                </div>

                <div className="flex gap-2">
                  <Button type="submit" disabled={uploading || files.length === 0} className="flex-1">
                    {uploading ? "Ingesting & Evaluating..." : "Upload & Process Logs"}
                  </Button>
                  {files.length > 0 && !uploading && (
                    <Button type="button" variant="secondary" onClick={clearSelectedFiles}>
                      Clear
                    </Button>
                  )}
                </div>
              </div>
            </div>

            {uploading && (
              <div className="space-y-1">
                <div className="flex justify-between text-xs text-[#94A3B8]">
                  <span>{uploadProgress < 100 ? "Uploading log file(s)..." : "Parsing & running detection rules..."}</span>
                  <span className="font-mono">{uploadProgress}%</span>
                </div>
                <div className="h-2 w-full overflow-hidden rounded-full bg-slate-800">
                  <div
                    className="h-full bg-[#22D3EE] transition-all duration-200"
                    style={{ width: `${uploadProgress}%` }}
                  />
                </div>
              </div>
            )}
          </form>
        </CardContent>
      </Card>

      <div className="grid grid-cols-1 gap-6 xl:grid-cols-3">
        <Card className="xl:col-span-2">
          <CardHeader className="flex flex-row items-center justify-between">
            <CardTitle>Import History</CardTitle>
            <Button size="sm" variant="secondary" onClick={loadJobs} disabled={loading}>
              <RefreshCw className={`h-3.5 w-3.5 ${loading ? "animate-spin" : ""}`} />
              Refresh
            </Button>
          </CardHeader>
          <CardContent>
            {jobs.length === 0 ? (
              <EmptyState
                title="No ingestion jobs yet"
                description="Upload a log file above to inspect line counts, duplicates skipped, and any parsing errors."
              />
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs">
                  <thead className="border-b border-slate-800 text-[#94A3B8]">
                    <tr>
                      <th className="py-2 pr-3">File</th>
                      <th className="py-2 pr-3">Source</th>
                      <th className="py-2 pr-3">Status</th>
                      <th className="py-2 pr-3 text-right">Total</th>
                      <th className="py-2 pr-3 text-right">Parsed</th>
                      <th className="py-2 pr-3 text-right">Dupes</th>
                      <th className="py-2 pr-3 text-right">Errors</th>
                      <th className="py-2 pr-3 text-right">Alerts</th>
                      <th className="py-2 text-right">Actions</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800/70">
                    {jobs.map((job) => (
                      <tr
                        key={job.id}
                        className={`cursor-pointer hover:bg-slate-800/40 ${
                          selectedJob?.id === job.id ? "bg-cyan-500/10" : ""
                        }`}
                        onClick={() => inspectJob(job.id)}
                      >
                        <td className="py-2.5 pr-3 font-medium text-slate-200">{job.filename}</td>
                        <td className="py-2.5 pr-3 font-mono text-[#94A3B8]">{job.source_type}</td>
                        <td className="py-2.5 pr-3">
                          <Badge value={job.status} />
                        </td>
                        <td className="py-2.5 pr-3 text-right">{job.total_lines}</td>
                        <td className="py-2.5 pr-3 text-right text-emerald-400">{job.parsed_events}</td>
                        <td className="py-2.5 pr-3 text-right text-[#94A3B8]">{job.duplicate_events}</td>
                        <td className="py-2.5 pr-3 text-right text-red-400">{job.failed_lines}</td>
                        <td className="py-2.5 pr-3 text-right text-orange-400">{job.alerts_generated}</td>
                        <td className="py-2.5 text-right" onClick={(e) => e.stopPropagation()}>
                          {!job.filename.startsWith("[LIVE]") && (
                            <Button
                              size="sm"
                              variant="ghost"
                              title="Reprocess file"
                              onClick={() => setReprocessTarget(job.id)}
                            >
                              <RotateCcw className="h-3.5 w-3.5" />
                            </Button>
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

        <Card>
          <CardHeader>
            <CardTitle>Job Diagnostics & Parsing Errors</CardTitle>
          </CardHeader>
          <CardContent>
            {!selectedJob ? (
              <EmptyState
                title="Select an ingestion job"
                description="Click any row in Import History to view line-level parsing errors and metadata."
              />
            ) : (
              <div className="space-y-4 text-xs">
                <div className="rounded-md border border-slate-800 bg-[#0B0F19] p-3 space-y-1.5">
                  <div className="flex items-center gap-2 font-semibold text-slate-200">
                    <FileText className="h-4 w-4 text-[#22D3EE]" />
                    {selectedJob.filename}
                  </div>
                  <div className="text-[#94A3B8]">
                    Started: {formatUtcOrLocal(selectedJob.started_at, settings.local_timezone)}
                  </div>
                  <div className="text-[#94A3B8]">Size: {selectedJob.file_size_bytes.toLocaleString()} bytes</div>
                </div>

                {selectedJob.parsing_errors && selectedJob.parsing_errors.length > 0 ? (
                  <div className="space-y-2">
                    <div className="flex items-center gap-1.5 font-semibold text-red-400">
                      <AlertCircle className="h-4 w-4" />
                      Malformed Lines ({selectedJob.parsing_errors.length})
                    </div>
                    <div className="max-h-80 space-y-2 overflow-y-auto pr-1">
                      {selectedJob.parsing_errors.map((err) => (
                        <div key={err.id} className="rounded-md border border-red-500/30 bg-red-500/5 p-2.5">
                          <div className="font-semibold text-red-300">
                            Line {err.line_number}: {err.error_reason}
                          </div>
                          <pre className="mt-1 overflow-x-auto whitespace-pre-wrap font-mono text-[11px] text-slate-300">
                            {err.raw_line}
                          </pre>
                        </div>
                      ))}
                    </div>
                  </div>
                ) : (
                  <div className="rounded-md border border-emerald-500/30 bg-emerald-500/5 p-3 text-emerald-300">
                    All lines in this job parsed cleanly without errors.
                  </div>
                )}
              </div>
            )}
          </CardContent>
        </Card>
      </div>

      <ConfirmDialog
        open={reprocessTarget !== null}
        title="Reprocess Log File"
        message="Reprocessing re-reads the stored log file, updates parsing errors, skips already-ingested duplicate events, and re-evaluates detection rules."
        confirmLabel="Reprocess"
        onConfirm={confirmReprocess}
        onCancel={() => setReprocessTarget(null)}
      />
    </div>
  );
}
