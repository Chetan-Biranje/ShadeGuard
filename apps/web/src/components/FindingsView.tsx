"use client";

import React, { useCallback, useEffect, useState } from "react";
import { Search } from "lucide-react";
import { apiFetch } from "@/lib/api";
import {
  Card,
  EmptyState,
  ErrorBanner,
  LoadingState,
  Pagination,
  SeverityBadge,
  StatusBadge,
} from "@/components/ui";

export interface FindingItem {
  id: string;
  scan_id: string;
  repository_id: string;
  fingerprint: string;
  category: string;
  scanner: string;
  rule_id: string;
  title: string;
  description: string;
  severity: string;
  status: string;
  file_path: string | null;
  line_start: number | null;
  cwe_id: string | null;
  cve_id: string | null;
  package_name: string | null;
  package_version: string | null;
  fixed_version: string | null;
  redacted_snippet: string | null;
  remediation: string | null;
  is_regression: boolean;
}

const STATUS_OPTIONS = ["open", "triaged", "false_positive", "resolved", "accepted_risk"];

export function FindingsView({
  title,
  subtitle,
  fixedCategory,
  categoryOptions,
}: {
  title: string;
  subtitle: string;
  fixedCategory?: string;
  categoryOptions?: string[];
}) {
  const [items, setItems] = useState<FindingItem[]>([]);
  const [total, setTotal] = useState(0);
  const [offset, setOffset] = useState(0);
  const [query, setQuery] = useState("");
  const [severity, setSeverity] = useState("");
  const [statusFilter, setStatusFilter] = useState("");
  const [categoryFilter, setCategoryFilter] = useState(fixedCategory ?? "");
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [updatingId, setUpdatingId] = useState<string | null>(null);

  const limit = 25;

  const loadFindings = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const params = new URLSearchParams({ limit: String(limit), offset: String(offset) });
      const activeCategory = fixedCategory ?? categoryFilter;
      if (activeCategory) params.set("category", activeCategory);
      if (severity) params.set("severity", severity);
      if (statusFilter) params.set("status", statusFilter);
      if (query.trim()) params.set("q", query.trim());

      const res = await apiFetch<{ items: FindingItem[]; total: number }>(
        `/api/v1/findings?${params.toString()}`,
      );
      setItems(res.items);
      setTotal(res.total);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load findings");
    } finally {
      setLoading(false);
    }
  }, [categoryFilter, fixedCategory, offset, query, severity, statusFilter]);

  useEffect(() => {
    void loadFindings();
  }, [loadFindings]);

  async function handleStatusChange(findingId: string, nextStatus: string) {
    setUpdatingId(findingId);
    try {
      const updated = await apiFetch<FindingItem>(`/api/v1/findings/${findingId}`, {
        method: "PATCH",
        body: JSON.stringify({ status: nextStatus }),
      });
      setItems((prev) => prev.map((f) => (f.id === findingId ? updated : f)));
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to update finding status");
    } finally {
      setUpdatingId(null);
    }
  }

  return (
    <div className="space-y-5">
      <div>
        <h1 className="text-xl font-bold text-slate-100">{title}</h1>
        <p className="text-xs text-slate-400">{subtitle}</p>
      </div>

      <Card>
        <div className="flex flex-wrap items-center gap-3">
          <div className="relative flex-1 min-w-[220px]">
            <Search className="pointer-events-none absolute left-3 top-2.5 h-4 w-4 text-slate-500" />
            <input
              type="search"
              aria-label="Search findings"
              value={query}
              onChange={(e) => {
                setOffset(0);
                setQuery(e.target.value);
              }}
              placeholder="Search rule, title, file, or package..."
              className="w-full rounded-lg border border-slate-700 bg-[#090d16] py-2 pl-9 pr-3 text-xs text-slate-100 focus:border-cyan-500 focus:outline-none"
            />
          </div>

          {!fixedCategory && (
            <select
              aria-label="Filter by category"
              value={categoryFilter}
              onChange={(e) => {
                setOffset(0);
                setCategoryFilter(e.target.value);
              }}
              className="rounded-lg border border-slate-700 bg-[#090d16] px-3 py-2 text-xs text-slate-200"
            >
              <option value="">All Categories</option>
              {(categoryOptions ?? ["sast", "sca", "secret", "container", "iac", "api", "license"]).map((c) => (
                <option key={c} value={c}>
                  {c.toUpperCase()}
                </option>
              ))}
            </select>
          )}

          <select
            aria-label="Filter by severity"
            value={severity}
            onChange={(e) => {
              setOffset(0);
              setSeverity(e.target.value);
            }}
            className="rounded-lg border border-slate-700 bg-[#090d16] px-3 py-2 text-xs text-slate-200"
          >
            <option value="">All Severities</option>
            <option value="critical">Critical</option>
            <option value="high">High</option>
            <option value="medium">Medium</option>
            <option value="low">Low</option>
            <option value="info">Info</option>
          </select>

          <select
            aria-label="Filter by lifecycle status"
            value={statusFilter}
            onChange={(e) => {
              setOffset(0);
              setStatusFilter(e.target.value);
            }}
            className="rounded-lg border border-slate-700 bg-[#090d16] px-3 py-2 text-xs text-slate-200"
          >
            <option value="">All Statuses</option>
            {STATUS_OPTIONS.map((st) => (
              <option key={st} value={st}>
                {st.replaceAll("_", " ")}
              </option>
            ))}
          </select>
        </div>
      </Card>

      {error && <ErrorBanner message={error} onRetry={() => void loadFindings()} />}

      {loading ? (
        <LoadingState />
      ) : items.length === 0 ? (
        <EmptyState
          title="No matching findings"
          description="Run a repository scan from Repositories or adjust your active filters."
        />
      ) : (
        <Card>
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-slate-800 text-slate-400">
                <tr>
                  <th className="py-3 pr-4">Severity</th>
                  <th className="py-3 pr-4">Rule / Category</th>
                  <th className="py-3 pr-4">Finding</th>
                  <th className="py-3 pr-4">Location</th>
                  <th className="py-3 pr-4">Status</th>
                  <th className="py-3">Triage</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {items.map((f) => (
                  <tr key={f.id} className="align-top hover:bg-slate-900/40">
                    <td className="py-3 pr-4">
                      <SeverityBadge severity={f.severity} />
                      {f.is_regression && (
                        <div className="mt-1 text-[10px] font-semibold text-amber-400">REGRESSION</div>
                      )}
                    </td>
                    <td className="py-3 pr-4">
                      <div className="font-mono text-slate-200">{f.rule_id}</div>
                      <div className="text-[11px] uppercase text-slate-400">
                        {f.category} · {f.scanner}
                      </div>
                    </td>
                    <td className="py-3 pr-4 max-w-md">
                      <div className="font-medium text-slate-100">{f.title}</div>
                      <div className="mt-0.5 text-slate-400">{f.description}</div>
                      {f.redacted_snippet && (
                        <pre className="mt-2 overflow-x-auto rounded bg-[#090d16] p-2 font-mono text-[11px] text-cyan-200">
                          {f.redacted_snippet}
                        </pre>
                      )}
                      {f.remediation && (
                        <div className="mt-1 text-[11px] text-emerald-300/90">Fix: {f.remediation}</div>
                      )}
                    </td>
                    <td className="py-3 pr-4 font-mono text-slate-300">
                      {f.file_path ?? "-"}
                      {f.line_start ? `:${f.line_start}` : ""}
                      {f.package_name && (
                        <div className="mt-1 text-[11px] text-slate-400">
                          {f.package_name}@{f.package_version}
                          {f.fixed_version ? ` → ${f.fixed_version}` : ""}
                        </div>
                      )}
                    </td>
                    <td className="py-3 pr-4">
                      <StatusBadge status={f.status} />
                    </td>
                    <td className="py-3">
                      <select
                        aria-label={`Change status for ${f.title}`}
                        disabled={updatingId === f.id}
                        value={f.status}
                        onChange={(e) => void handleStatusChange(f.id, e.target.value)}
                        className="rounded border border-slate-700 bg-[#090d16] px-2 py-1 text-xs text-slate-200"
                      >
                        {STATUS_OPTIONS.map((st) => (
                          <option key={st} value={st}>
                            {st.replaceAll("_", " ")}
                          </option>
                        ))}
                      </select>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <Pagination total={total} limit={limit} offset={offset} onPageChange={setOffset} />
        </Card>
      )}
    </div>
  );
}
