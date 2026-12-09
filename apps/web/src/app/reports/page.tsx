"use client";

import React, { useCallback, useEffect, useState } from "react";
import { Download } from "lucide-react";
import { apiDownload, apiFetch } from "@/lib/api";
import { Card, EmptyState, ErrorBanner, LoadingState } from "@/components/ui";

interface ScanRow {
  id: string;
  repository_name: string | null;
  status: string;
  summary_counts: Record<string, number>;
  started_at: string;
}

export default function ReportsPage() {
  const [scans, setScans] = useState<ScanRow[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await apiFetch<{ items: ScanRow[] }>("/api/v1/scans?limit=30");
      setScans(res.items.filter((s) => s.status === "completed"));
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load completed scans");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  return (
    <div className="space-y-5">
      <div>
        <h1 className="text-xl font-bold text-slate-100">Reports</h1>
        <p className="text-xs text-slate-400">Export verified scan reports in JSON, SARIF 2.1.0, HTML, or PDF.</p>
      </div>

      {error && <ErrorBanner message={error} onRetry={() => void load()} />}
      {loading ? (
        <LoadingState />
      ) : scans.length === 0 ? (
        <EmptyState title="No completed scans to export" description="Complete a repository scan first." />
      ) : (
        <Card>
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-slate-800 text-slate-400">
                <tr>
                  <th className="py-2 pr-4">Repository</th>
                  <th className="py-2 pr-4">Findings</th>
                  <th className="py-2 pr-4">Date</th>
                  <th className="py-2">Export Formats</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {scans.map((s) => (
                  <tr key={s.id}>
                    <td className="py-3 pr-4 font-medium text-slate-100">{s.repository_name ?? s.id.slice(0, 8)}</td>
                    <td className="py-3 pr-4 text-slate-300">{s.summary_counts?.total ?? 0}</td>
                    <td className="py-3 pr-4 text-slate-400">{new Date(s.started_at).toLocaleString()}</td>
                    <td className="py-3">
                      <div className="flex flex-wrap gap-2">
                        {(["json", "sarif", "html", "pdf"] as const).map((fmt) => (
                          <button
                            key={fmt}
                            type="button"
                            onClick={() =>
                              void apiDownload(
                                `/api/v1/reports/export?scan_id=${s.id}&format=${fmt}`,
                                `shadeguard-${s.id.slice(0, 8)}.${fmt}`,
                              )
                            }
                            className="inline-flex items-center gap-1 rounded border border-slate-700 px-2.5 py-1 uppercase text-[11px] text-slate-200 hover:border-cyan-500"
                          >
                            <Download className="h-3 w-3" /> {fmt}
                          </button>
                        ))}
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </Card>
      )}
    </div>
  );
}
