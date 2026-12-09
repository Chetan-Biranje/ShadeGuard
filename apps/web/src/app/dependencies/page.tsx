"use client";

import React, { useCallback, useEffect, useState } from "react";
import { Search } from "lucide-react";
import { apiFetch } from "@/lib/api";
import { Card, EmptyState, ErrorBanner, LoadingState, Pagination } from "@/components/ui";

interface DepItem {
  id: string;
  name: string;
  version: string;
  ecosystem: string;
  license_id: string;
  purl: string;
  file_path: string;
  is_direct: boolean;
}

export default function DependenciesPage() {
  const [items, setItems] = useState<DepItem[]>([]);
  const [total, setTotal] = useState(0);
  const [offset, setOffset] = useState(0);
  const [q, setQ] = useState("");
  const [ecosystem, setEcosystem] = useState("");
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const limit = 30;

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const params = new URLSearchParams({ limit: String(limit), offset: String(offset) });
      if (q.trim()) params.set("q", q.trim());
      if (ecosystem) params.set("ecosystem", ecosystem);
      const res = await apiFetch<{ items: DepItem[]; total: number }>(
        `/api/v1/dependencies?${params.toString()}`,
      );
      setItems(res.items);
      setTotal(res.total);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load dependencies");
    } finally {
      setLoading(false);
    }
  }, [ecosystem, offset, q]);

  useEffect(() => {
    void load();
  }, [load]);

  return (
    <div className="space-y-5">
      <div>
        <h1 className="text-xl font-bold text-slate-100">Dependencies</h1>
        <p className="text-xs text-slate-400">Software component inventory parsed from manifests and lockfiles.</p>
      </div>

      <Card>
        <div className="flex flex-wrap gap-3">
          <div className="relative flex-1 min-w-[220px]">
            <Search className="pointer-events-none absolute left-3 top-2.5 h-4 w-4 text-slate-500" />
            <input
              type="search"
              value={q}
              onChange={(e) => {
                setOffset(0);
                setQ(e.target.value);
              }}
              placeholder="Filter package name..."
              className="w-full rounded-lg border border-slate-700 bg-[#090d16] py-2 pl-9 pr-3 text-xs text-slate-100"
            />
          </div>
          <select
            value={ecosystem}
            onChange={(e) => {
              setOffset(0);
              setEcosystem(e.target.value);
            }}
            className="rounded-lg border border-slate-700 bg-[#090d16] px-3 py-2 text-xs text-slate-200"
          >
            <option value="">All Ecosystems</option>
            <option value="pypi">PyPI</option>
            <option value="npm">npm</option>
            <option value="golang">Go</option>
          </select>
        </div>
      </Card>

      {error && <ErrorBanner message={error} onRetry={() => void load()} />}
      {loading ? (
        <LoadingState />
      ) : items.length === 0 ? (
        <EmptyState title="No dependencies indexed" description="Run a scan on a repository containing manifests." />
      ) : (
        <Card>
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-slate-800 text-slate-400">
                <tr>
                  <th className="py-2 pr-4">Package</th>
                  <th className="py-2 pr-4">Version</th>
                  <th className="py-2 pr-4">Ecosystem</th>
                  <th className="py-2 pr-4">License</th>
                  <th className="py-2 pr-4">PURL</th>
                  <th className="py-2">Manifest</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {items.map((d) => (
                  <tr key={d.id}>
                    <td className="py-2.5 pr-4 font-medium text-slate-100">{d.name}</td>
                    <td className="py-2.5 pr-4 font-mono text-cyan-300">{d.version}</td>
                    <td className="py-2.5 pr-4 uppercase text-slate-400">{d.ecosystem}</td>
                    <td className="py-2.5 pr-4 text-slate-300">{d.license_id}</td>
                    <td className="py-2.5 pr-4 font-mono text-[11px] text-slate-400">{d.purl}</td>
                    <td className="py-2.5 font-mono text-slate-400">{d.file_path}</td>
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
