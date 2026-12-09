"use client";

import React, { useCallback, useEffect, useState } from "react";
import { Download } from "lucide-react";
import { apiDownload, apiFetch } from "@/lib/api";
import { Card, EmptyState, ErrorBanner, LoadingState } from "@/components/ui";

interface SBOMItem {
  id: string;
  scan_id: string;
  repository_id: string;
  sbom_format: string;
  spec_version: string;
  component_count: number;
  created_at: string;
}

export default function SBOMExplorerPage() {
  const [items, setItems] = useState<SBOMItem[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await apiFetch<{ items: SBOMItem[] }>("/api/v1/sboms");
      setItems(res.items);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load SBOMs");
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
        <h1 className="text-xl font-bold text-slate-100">SBOM Explorer</h1>
        <p className="text-xs text-slate-400">
          Inspect and download generated SPDX 2.3 and CycloneDX 1.5 Software Bills of Materials.
        </p>
      </div>

      {error && <ErrorBanner message={error} onRetry={() => void load()} />}
      {loading ? (
        <LoadingState />
      ) : items.length === 0 ? (
        <EmptyState title="No SBOM artifacts yet" description="SBOMs are generated automatically during scans." />
      ) : (
        <Card>
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-slate-800 text-slate-400">
                <tr>
                  <th className="py-2 pr-4">Format</th>
                  <th className="py-2 pr-4">Spec Version</th>
                  <th className="py-2 pr-4">Components</th>
                  <th className="py-2 pr-4">Scan ID</th>
                  <th className="py-2 pr-4">Created</th>
                  <th className="py-2">Download</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {items.map((s) => (
                  <tr key={s.id}>
                    <td className="py-3 pr-4 font-semibold uppercase text-cyan-300">{s.sbom_format}</td>
                    <td className="py-3 pr-4 text-slate-300">{s.spec_version}</td>
                    <td className="py-3 pr-4 text-slate-200">{s.component_count}</td>
                    <td className="py-3 pr-4 font-mono text-slate-400">{s.scan_id.slice(0, 8)}</td>
                    <td className="py-3 pr-4 text-slate-400">{new Date(s.created_at).toLocaleString()}</td>
                    <td className="py-3">
                      <button
                        type="button"
                        onClick={() =>
                          void apiDownload(
                            `/api/v1/sboms/${s.id}/download`,
                            `shadeguard-${s.id.slice(0, 8)}.${s.sbom_format}.json`,
                          )
                        }
                        className="inline-flex items-center gap-1.5 rounded border border-slate-700 px-3 py-1 text-xs text-slate-200 hover:border-cyan-500"
                      >
                        <Download className="h-3.5 w-3.5" /> Export JSON
                      </button>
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
