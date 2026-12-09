"use client";

import React, { useCallback, useEffect, useState } from "react";
import { apiFetch } from "@/lib/api";
import { Card, EmptyState, ErrorBanner, LoadingState, Pagination, StatusBadge } from "@/components/ui";

interface ScanItem {
  id: string;
  repository_name: string | null;
  status: string;
  scanners_used: string[];
  summary_counts: Record<string, number>;
  regression_delta: { new_findings?: number; resolved_since_previous?: number };
  policy_passed: boolean | null;
  duration_ms: number | null;
  started_at: string;
}

export default function ScanHistoryPage() {
  const [items, setItems] = useState<ScanItem[]>([]);
  const [total, setTotal] = useState(0);
  const [offset, setOffset] = useState(0);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const limit = 25;

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await apiFetch<{ items: ScanItem[]; total: number }>(
        `/api/v1/scans?limit=${limit}&offset=${offset}`,
      );
      setItems(res.items);
      setTotal(res.total);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load scans");
    } finally {
      setLoading(false);
    }
  }, [offset]);

  useEffect(() => {
    void load();
  }, [load]);

  return (
    <div className="space-y-5">
      <div>
        <h1 className="text-xl font-bold text-slate-100">Scan History</h1>
        <p className="text-xs text-slate-400">Execution timeline, scanner coverage, and regression tracking.</p>
      </div>

      {error && <ErrorBanner message={error} onRetry={() => void load()} />}
      {loading ? (
        <LoadingState />
      ) : items.length === 0 ? (
        <EmptyState title="No scan history" description="Run a scan from the Repositories page." />
      ) : (
        <Card>
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-slate-800 text-slate-400">
                <tr>
                  <th className="py-2 pr-4">Repository</th>
                  <th className="py-2 pr-4">Status</th>
                  <th className="py-2 pr-4">Scanners</th>
                  <th className="py-2 pr-4">Summary</th>
                  <th className="py-2 pr-4">Regressions</th>
                  <th className="py-2 pr-4">Duration</th>
                  <th className="py-2">Started</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {items.map((s) => (
                  <tr key={s.id}>
                    <td className="py-3 pr-4 font-medium text-slate-100">{s.repository_name ?? s.id.slice(0, 8)}</td>
                    <td className="py-3 pr-4">
                      <StatusBadge status={s.status} />
                    </td>
                    <td className="py-3 pr-4 font-mono text-[11px] text-slate-400">
                      {s.scanners_used.join(", ") || "-"}
                    </td>
                    <td className="py-3 pr-4 text-slate-300">{s.summary_counts?.total ?? 0} findings</td>
                    <td className="py-3 pr-4 text-slate-300">
                      +{s.regression_delta?.new_findings ?? 0} / -{s.regression_delta?.resolved_since_previous ?? 0}
                    </td>
                    <td className="py-3 pr-4 text-slate-400">{s.duration_ms ?? 0} ms</td>
                    <td className="py-3 text-slate-400">{new Date(s.started_at).toLocaleString()}</td>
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
