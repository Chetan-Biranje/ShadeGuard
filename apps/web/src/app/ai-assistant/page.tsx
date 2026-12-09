"use client";

import React, { useCallback, useEffect, useState } from "react";
import { Check, Sparkles, X } from "lucide-react";
import { apiFetch } from "@/lib/api";
import { Card, EmptyState, ErrorBanner, LoadingState, StatusBadge } from "@/components/ui";
import type { FindingItem } from "@/components/FindingsView";

interface RemediationItem {
  id: string;
  finding_id: string;
  provider: string;
  model: string;
  root_cause: string;
  explanation: string;
  suggested_patch: string;
  confidence: string;
  approval_status: string;
  created_at: string;
}

export default function AIAssistantPage() {
  const [findings, setFindings] = useState<FindingItem[]>([]);
  const [remediations, setRemediations] = useState<RemediationItem[]>([]);
  const [selectedFinding, setSelectedFinding] = useState("");
  const [provider, setProvider] = useState("auto");
  const [loading, setLoading] = useState(true);
  const [analyzing, setAnalyzing] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const [fRes, rRes] = await Promise.all([
        apiFetch<{ items: FindingItem[] }>("/api/v1/findings?limit=50"),
        apiFetch<{ items: RemediationItem[] }>("/api/v1/ai/remediations"),
      ]);
      setFindings(fRes.items);
      setRemediations(rRes.items);
      if (fRes.items.length > 0 && !selectedFinding) {
        setSelectedFinding(fRes.items[0].id);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load AI assistant");
    } finally {
      setLoading(false);
    }
  }, [selectedFinding]);

  useEffect(() => {
    void load();
  }, [load]);

  async function handleAnalyze(e: React.FormEvent) {
    e.preventDefault();
    if (!selectedFinding) return;
    setAnalyzing(true);
    setError(null);
    try {
      await apiFetch("/api/v1/ai/analyze", {
        method: "POST",
        body: JSON.stringify({ finding_id: selectedFinding, provider }),
      });
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : "AI analysis failed");
    } finally {
      setAnalyzing(false);
    }
  }

  async function handleDecision(id: string, decision: "approved" | "rejected") {
    try {
      await apiFetch(`/api/v1/ai/remediations/${id}/decision`, {
        method: "POST",
        body: JSON.stringify({ decision }),
      });
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to submit approval decision");
    }
  }

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-xl font-bold text-slate-100">AI Security Assistant</h1>
        <p className="text-xs text-slate-400">
          Credentials are automatically redacted before AI analysis. Remote cloud AI requires explicit opt-in, and all
          patches require human approval.
        </p>
      </div>

      <Card title="Generate Defensive Root-Cause & Remediation Patch">
        <form onSubmit={handleAnalyze} className="grid gap-3 md:grid-cols-4">
          <select
            value={selectedFinding}
            onChange={(e) => setSelectedFinding(e.target.value)}
            className="md:col-span-2 rounded-lg border border-slate-700 bg-[#090d16] px-3 py-2 text-xs text-slate-100"
          >
            {findings.length === 0 && <option value="">No findings available</option>}
            {findings.map((f) => (
              <option key={f.id} value={f.id}>
                [{f.severity.toUpperCase()}] {f.rule_id} — {f.title}
              </option>
            ))}
          </select>
          <select
            value={provider}
            onChange={(e) => setProvider(e.target.value)}
            className="rounded-lg border border-slate-700 bg-[#090d16] px-3 py-2 text-xs text-slate-100"
          >
            <option value="auto">Auto (Ollama → Local Rule Fallback)</option>
            <option value="ollama">Local Ollama</option>
            <option value="local">Local Deterministic Guidance</option>
            <option value="cloud">Cloud AI (Requires Opt-In)</option>
          </select>
          <button
            type="submit"
            disabled={analyzing || !selectedFinding}
            className="inline-flex items-center justify-center gap-2 rounded-lg bg-cyan-600 px-4 py-2 text-xs font-semibold text-white hover:bg-cyan-500 disabled:opacity-50"
          >
            <Sparkles className="h-3.5 w-3.5" />
            {analyzing ? "Analyzing..." : "Analyze Finding"}
          </button>
        </form>
      </Card>

      {error && <ErrorBanner message={error} onRetry={() => void load()} />}
      {loading ? (
        <LoadingState />
      ) : remediations.length === 0 ? (
        <EmptyState
          title="No AI remediations generated yet"
          description="Select a finding above to produce a root-cause explanation and human-reviewed patch."
        />
      ) : (
        <div className="space-y-4">
          {remediations.map((r) => (
            <Card
              key={r.id}
              title={r.root_cause}
              subtitle={`Provider: ${r.provider} (${r.model}) · Confidence: ${r.confidence}`}
              actions={<StatusBadge status={r.approval_status} />}
            >
              <p className="text-xs text-slate-300">{r.explanation}</p>
              <pre className="mt-3 overflow-x-auto rounded-lg bg-[#090d16] p-3 font-mono text-[11px] text-emerald-300">
                {r.suggested_patch}
              </pre>
              {r.approval_status === "pending_approval" && (
                <div className="mt-4 flex gap-2">
                  <button
                    type="button"
                    onClick={() => void handleDecision(r.id, "approved")}
                    className="inline-flex items-center gap-1 rounded bg-emerald-700 px-3 py-1.5 text-xs font-semibold text-white hover:bg-emerald-600"
                  >
                    <Check className="h-3.5 w-3.5" /> Approve Patch
                  </button>
                  <button
                    type="button"
                    onClick={() => void handleDecision(r.id, "rejected")}
                    className="inline-flex items-center gap-1 rounded border border-red-700 px-3 py-1.5 text-xs font-semibold text-red-200 hover:bg-red-950/60"
                  >
                    <X className="h-3.5 w-3.5" /> Reject
                  </button>
                </div>
              )}
            </Card>
          ))}
        </div>
      )}
    </div>
  );
}
