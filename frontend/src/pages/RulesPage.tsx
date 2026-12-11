import React, { useCallback, useEffect, useState } from "react";
import { Play, Plus, Save } from "lucide-react";
import { Badge } from "@/components/ui/Badge";
import { Button } from "@/components/ui/Button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/Card";
import { useToast } from "@/hooks/useToast";
import { api } from "@/services/api";
import type { DetectionRule, SeverityLevel } from "@/types";

interface RuleDraft {
  id: number;
  rule_key: string;
  name: string;
  description: string;
  severity: SeverityLevel;
  enabled: boolean;
  threshold: string;
  window_minutes: string;
  distinct_target_threshold: string;
  has_distinct_target: boolean;
}

function toDraft(r: DetectionRule): RuleDraft {
  return {
    id: r.id,
    rule_key: r.rule_key,
    name: r.name,
    description: r.description,
    severity: r.severity,
    enabled: r.enabled,
    threshold: String(r.threshold),
    window_minutes: String(r.window_minutes),
    distinct_target_threshold: r.distinct_target_threshold !== null ? String(r.distinct_target_threshold) : "",
    has_distinct_target: r.distinct_target_threshold !== null,
  };
}

function normalizeRuleKey(raw: string): string {
  return raw
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "_")
    .replace(/^_+|_+$/g, "");
}

export function RulesPage() {
  const [drafts, setDrafts] = useState<RuleDraft[]>([]);
  const [loading, setLoading] = useState(true);
  const [savingId, setSavingId] = useState<number | null>(null);
  const [creating, setCreating] = useState(false);
  const [evaluating, setEvaluating] = useState(false);
  const [formError, setFormError] = useState<string | null>(null);

  const [showCreate, setShowCreate] = useState(false);
  const [newRuleKey, setNewRuleKey] = useState("");
  const [newName, setNewName] = useState("");
  const [newDescription, setNewDescription] = useState("");
  const [newSeverity, setNewSeverity] = useState<SeverityLevel>("Medium");
  const [newThreshold, setNewThreshold] = useState("5");
  const [newWindow, setNewWindow] = useState("5");
  const [newCategory, setNewCategory] = useState("authentication");
  const [newOutcome, setNewOutcome] = useState("failure");
  const [newKeyword, setNewKeyword] = useState("");

  const { notify } = useToast();

  const loadRules = useCallback(async () => {
    setLoading(true);
    try {
      const data = await api.listRules();
      setDrafts(data.map(toDraft));
    } catch (err) {
      notify(err instanceof Error ? err.message : "Failed to load detection rules", "error");
    } finally {
      setLoading(false);
    }
  }, [notify]);

  useEffect(() => {
    loadRules();
  }, [loadRules]);

  const updateDraft = (id: number, patch: Partial<RuleDraft>) => {
    setDrafts((prev) => prev.map((d) => (d.id === id ? { ...d, ...patch } : d)));
  };

  const saveRule = async (draft: RuleDraft) => {
    const name = draft.name.trim();
    const description = draft.description.trim();
    const threshold = Number.parseInt(draft.threshold, 10);
    const windowMinutes = Number.parseInt(draft.window_minutes, 10);

    if (name.length < 2) {
      notify("Rule Name must be at least 2 characters.", "error");
      return;
    }
    if (description.length < 4) {
      notify("Rule Description must be at least 4 characters.", "error");
      return;
    }
    if (!Number.isFinite(threshold) || threshold < 1 || threshold > 10000) {
      notify("Threshold must be a whole number between 1 and 10000.", "error");
      return;
    }
    if (!Number.isFinite(windowMinutes) || windowMinutes < 1 || windowMinutes > 1440) {
      notify("Window (Minutes) must be a whole number between 1 and 1440.", "error");
      return;
    }

    let distinctThreshold: number | null = null;
    if (draft.has_distinct_target) {
      const parsedDistinct = Number.parseInt(draft.distinct_target_threshold, 10);
      if (!Number.isFinite(parsedDistinct) || parsedDistinct < 1 || parsedDistinct > 1000) {
        notify("Distinct Usernames threshold must be between 1 and 1000.", "error");
        return;
      }
      distinctThreshold = parsedDistinct;
    }

    setSavingId(draft.id);
    try {
      await api.updateRule(draft.id, {
        name,
        description,
        enabled: draft.enabled,
        severity: draft.severity,
        threshold,
        window_minutes: windowMinutes,
        distinct_target_threshold: distinctThreshold,
      });
      notify(`Saved configuration for '${name}'.`, "success");
      await loadRules();
    } catch (err) {
      notify(err instanceof Error ? err.message : "Failed to save rule", "error");
    } finally {
      setSavingId(null);
    }
  };

  const handleCreateRule = async (e: React.FormEvent) => {
    e.preventDefault();
    setFormError(null);

    const name = newName.trim();
    const description = newDescription.trim();
    const normalizedKey = normalizeRuleKey(newRuleKey || name);
    const threshold = Number.parseInt(newThreshold, 10);
    const windowMinutes = Number.parseInt(newWindow, 10);

    if (name.length < 2) {
      setFormError("Rule Name must be at least 2 characters.");
      return;
    }
    if (normalizedKey.length < 2) {
      setFormError("Rule Key must contain at least 2 alphanumeric characters.");
      return;
    }
    if (description.length < 4) {
      setFormError("Description must be at least 4 characters.");
      return;
    }
    if (!Number.isFinite(threshold) || threshold < 1 || threshold > 10000) {
      setFormError("Threshold must be between 1 and 10000.");
      return;
    }
    if (!Number.isFinite(windowMinutes) || windowMinutes < 1 || windowMinutes > 1440) {
      setFormError("Window (Minutes) must be between 1 and 1440.");
      return;
    }

    setCreating(true);
    try {
      await api.createRule({
        rule_key: normalizedKey,
        name,
        description,
        severity: newSeverity,
        enabled: true,
        threshold,
        window_minutes: windowMinutes,
        config_json: JSON.stringify({
          event_category: newCategory || undefined,
          event_outcome: newOutcome,
          keyword: newKeyword.trim() || undefined,
        }),
      });
      notify(`Created rule '${name}' (${normalizedKey}).`, "success");
      setNewRuleKey("");
      setNewName("");
      setNewDescription("");
      setNewThreshold("5");
      setNewWindow("5");
      setNewKeyword("");
      setShowCreate(false);
      await loadRules();
    } catch (err) {
      const msg = err instanceof Error ? err.message : "Failed to create rule";
      setFormError(msg);
      notify(msg, "error");
    } finally {
      setCreating(false);
    }
  };

  const handleEvaluateAll = async () => {
    setEvaluating(true);
    try {
      const res = await api.evaluateRules();
      notify(`Evaluation complete: ${res.alerts_triggered_or_updated} alert(s) triggered or updated.`, "success");
    } catch (err) {
      notify(err instanceof Error ? err.message : "Failed to run rule evaluation", "error");
    } finally {
      setEvaluating(false);
    }
  };

  return (
    <div className="space-y-5">
      <Card>
        <CardHeader className="flex flex-wrap items-center justify-between gap-2">
          <CardTitle>Rule-Based Detection Engine Configuration</CardTitle>
          <div className="flex gap-2">
            <Button size="sm" variant="secondary" onClick={handleEvaluateAll} disabled={evaluating}>
              <Play className="h-3.5 w-3.5" />
              {evaluating ? "Evaluating..." : "Run Rules on Stored Events"}
            </Button>
            <Button size="sm" onClick={() => setShowCreate((s) => !s)}>
              <Plus className="h-3.5 w-3.5" />
              {showCreate ? "Close Form" : "New Rule"}
            </Button>
          </div>
        </CardHeader>
        <CardContent className="space-y-4">
          {showCreate && (
            <form
              noValidate
              onSubmit={handleCreateRule}
              className="space-y-3 rounded-lg border border-cyan-500/30 bg-[#0B0F19] p-4 text-xs"
            >
              <div className="font-semibold text-[#22D3EE]">Create Custom Detection Rule</div>
              {formError && (
                <div className="rounded border border-red-500/40 bg-red-500/10 px-3 py-2 text-red-300">
                  {formError}
                </div>
              )}
              <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-4">
                <div>
                  <label className="mb-1 block text-[#94A3B8]">Rule Name</label>
                  <input
                    type="text"
                    value={newName}
                    onChange={(e) => setNewName(e.target.value)}
                    placeholder="e.g. Custom SSH Spike"
                    className="w-full rounded border border-slate-700 bg-[#111827] px-2.5 py-1.5 text-slate-100"
                  />
                </div>
                <div>
                  <label className="mb-1 block text-[#94A3B8]">Rule Key (auto-formatted if blank)</label>
                  <input
                    type="text"
                    value={newRuleKey}
                    onChange={(e) => setNewRuleKey(e.target.value)}
                    placeholder={normalizeRuleKey(newName) || "e.g. custom_ssh_spike"}
                    className="w-full rounded border border-slate-700 bg-[#111827] px-2.5 py-1.5 font-mono text-slate-100"
                  />
                </div>
                <div>
                  <label className="mb-1 block text-[#94A3B8]">Severity</label>
                  <select
                    value={newSeverity}
                    onChange={(e) => setNewSeverity(e.target.value as SeverityLevel)}
                    className="w-full rounded border border-slate-700 bg-[#111827] px-2.5 py-1.5 text-slate-100"
                  >
                    <option value="Critical">Critical</option>
                    <option value="High">High</option>
                    <option value="Medium">Medium</option>
                    <option value="Low">Low</option>
                  </select>
                </div>
                <div className="flex gap-2">
                  <div className="flex-1">
                    <label className="mb-1 block text-[#94A3B8]">Threshold</label>
                    <input
                      type="number"
                      min={1}
                      value={newThreshold}
                      onChange={(e) => setNewThreshold(e.target.value)}
                      className="w-full rounded border border-slate-700 bg-[#111827] px-2.5 py-1.5 font-mono text-slate-100"
                    />
                  </div>
                  <div className="flex-1">
                    <label className="mb-1 block text-[#94A3B8]">Window (m)</label>
                    <input
                      type="number"
                      min={1}
                      value={newWindow}
                      onChange={(e) => setNewWindow(e.target.value)}
                      className="w-full rounded border border-slate-700 bg-[#111827] px-2.5 py-1.5 font-mono text-slate-100"
                    />
                  </div>
                </div>
              </div>

              <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
                <div>
                  <label className="mb-1 block text-[#94A3B8]">Match Event Category</label>
                  <select
                    value={newCategory}
                    onChange={(e) => setNewCategory(e.target.value)}
                    className="w-full rounded border border-slate-700 bg-[#111827] px-2.5 py-1.5 text-slate-100"
                  >
                    <option value="">Any Category</option>
                    <option value="authentication">Authentication</option>
                    <option value="web">Web</option>
                    <option value="account_management">Account Management</option>
                    <option value="privilege">Privilege</option>
                    <option value="process">Process</option>
                    <option value="service">Service</option>
                  </select>
                </div>
                <div>
                  <label className="mb-1 block text-[#94A3B8]">Match Outcome</label>
                  <select
                    value={newOutcome}
                    onChange={(e) => setNewOutcome(e.target.value)}
                    className="w-full rounded border border-slate-700 bg-[#111827] px-2.5 py-1.5 text-slate-100"
                  >
                    <option value="failure">Failure</option>
                    <option value="success">Success</option>
                    <option value="any">Any Outcome</option>
                  </select>
                </div>
                <div>
                  <label className="mb-1 block text-[#94A3B8]">Action / URL Keyword (optional)</label>
                  <input
                    type="text"
                    value={newKeyword}
                    onChange={(e) => setNewKeyword(e.target.value)}
                    placeholder="e.g. sudo or /wp-admin"
                    className="w-full rounded border border-slate-700 bg-[#111827] px-2.5 py-1.5 text-slate-100"
                  />
                </div>
              </div>

              <div>
                <label className="mb-1 block text-[#94A3B8]">Description</label>
                <input
                  type="text"
                  value={newDescription}
                  onChange={(e) => setNewDescription(e.target.value)}
                  placeholder="Describe the detection condition..."
                  className="w-full rounded border border-slate-700 bg-[#111827] px-2.5 py-1.5 text-slate-100"
                />
              </div>
              <Button type="submit" size="sm" disabled={creating}>
                {creating ? "Creating..." : "Create Rule"}
              </Button>
            </form>
          )}

          {loading ? (
            <div className="py-8 text-center text-sm text-[#94A3B8]">Loading detection rules...</div>
          ) : (
            <div className="space-y-4">
              {drafts.map((draft) => (
                <div key={draft.id} className="space-y-3 rounded-lg border border-slate-800 bg-[#0B0F19] p-4">
                  <div className="flex flex-wrap items-center justify-between gap-3">
                    <div className="flex-1 space-y-1.5">
                      <div className="flex flex-wrap items-center gap-2.5">
                        <input
                          type="text"
                          aria-label={`Rule name for ${draft.rule_key}`}
                          value={draft.name}
                          onChange={(e) => updateDraft(draft.id, { name: e.target.value })}
                          className="rounded border border-slate-800 bg-[#111827] px-2 py-1 text-sm font-semibold text-slate-100"
                        />
                        <Badge value={draft.severity} variant="severity" />
                        <span className="font-mono text-xs text-[#94A3B8]">{draft.rule_key}</span>
                      </div>
                      <input
                        type="text"
                        aria-label={`Rule description for ${draft.rule_key}`}
                        value={draft.description}
                        onChange={(e) => updateDraft(draft.id, { description: e.target.value })}
                        className="w-full rounded border border-slate-800 bg-[#111827] px-2 py-1 text-xs text-[#94A3B8]"
                      />
                    </div>

                    <label className="flex cursor-pointer items-center gap-2 text-xs text-slate-200">
                      <input
                        type="checkbox"
                        checked={draft.enabled}
                        onChange={(e) => updateDraft(draft.id, { enabled: e.target.checked })}
                        className="h-4 w-4 accent-[#22D3EE]"
                      />
                      Enabled
                    </label>
                  </div>

                  <div className="flex flex-wrap items-end gap-4 pt-1 text-xs">
                    <div>
                      <label className="mb-1 block text-[#94A3B8]">Severity</label>
                      <select
                        value={draft.severity}
                        onChange={(e) => updateDraft(draft.id, { severity: e.target.value as SeverityLevel })}
                        className="rounded border border-slate-700 bg-[#111827] px-2.5 py-1.5 text-slate-100"
                      >
                        <option value="Critical">Critical</option>
                        <option value="High">High</option>
                        <option value="Medium">Medium</option>
                        <option value="Low">Low</option>
                      </select>
                    </div>

                    <div>
                      <label className="mb-1 block text-[#94A3B8]">Threshold</label>
                      <input
                        type="number"
                        min={1}
                        value={draft.threshold}
                        onChange={(e) => updateDraft(draft.id, { threshold: e.target.value })}
                        className="w-24 rounded border border-slate-700 bg-[#111827] px-2.5 py-1.5 font-mono text-slate-100"
                      />
                    </div>

                    <div>
                      <label className="mb-1 block text-[#94A3B8]">Window (Minutes)</label>
                      <input
                        type="number"
                        min={1}
                        value={draft.window_minutes}
                        onChange={(e) => updateDraft(draft.id, { window_minutes: e.target.value })}
                        className="w-28 rounded border border-slate-700 bg-[#111827] px-2.5 py-1.5 font-mono text-slate-100"
                      />
                    </div>

                    {draft.has_distinct_target && (
                      <div>
                        <label className="mb-1 block text-[#94A3B8]">Distinct Usernames</label>
                        <input
                          type="number"
                          min={1}
                          value={draft.distinct_target_threshold}
                          onChange={(e) => updateDraft(draft.id, { distinct_target_threshold: e.target.value })}
                          className="w-28 rounded border border-slate-700 bg-[#111827] px-2.5 py-1.5 font-mono text-slate-100"
                        />
                      </div>
                    )}

                    <Button size="sm" onClick={() => saveRule(draft)} disabled={savingId === draft.id}>
                      <Save className="h-3.5 w-3.5" />
                      {savingId === draft.id ? "Saving..." : "Save Rule"}
                    </Button>
                  </div>
                </div>
              ))}
            </div>
          )}
        </CardContent>
      </Card>
    </div>
  );
}
