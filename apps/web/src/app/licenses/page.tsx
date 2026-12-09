"use client";

import React, { useCallback, useEffect, useState } from "react";
import { apiFetch } from "@/lib/api";
import { BarChartCard, Card, EmptyState, ErrorBanner, LoadingState, SeverityBadge } from "@/components/ui";

interface LicenseSummary {
  distribution: Array<{ license: string; count: number }>;
  violations: Array<{
    id: string;
    title: string;
    severity: string;
    file_path: string | null;
    package_name: string | null;
    status: string;
  }>;
}

export default function LicenseCompliancePage() {
  const [data, setData] = useState<LicenseSummary | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await apiFetch<LicenseSummary>("/api/v1/licenses/summary");
      setData(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load license compliance");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  if (loading) return <LoadingState />;
  if (error) return <ErrorBanner message={error} onRetry={() => void load()} />;
  if (!data) return null;

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-xl font-bold text-slate-100">License Compliance</h1>
        <p className="text-xs text-slate-400">Open-source license distribution and policy deny-list violations.</p>
      </div>

      {data.distribution.length === 0 ? (
        <EmptyState title="No license inventory yet" description="Scan a repository with dependency manifests first." />
      ) : (
        <BarChartCard
          title="Discovered Dependency Licenses"
          items={data.distribution.map((d) => ({ label: d.license, value: d.count, color: "#06b6d4" }))}
        />
      )}

      <Card title="License Policy Violations">
        {data.violations.length === 0 ? (
          <p className="text-xs text-emerald-300">No blocked license violations detected.</p>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-slate-800 text-slate-400">
                <tr>
                  <th className="py-2 pr-4">Severity</th>
                  <th className="py-2 pr-4">Title</th>
                  <th className="py-2 pr-4">Package</th>
                  <th className="py-2">File</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {data.violations.map((v) => (
                  <tr key={v.id}>
                    <td className="py-2 pr-4">
                      <SeverityBadge severity={v.severity} />
                    </td>
                    <td className="py-2 pr-4 text-slate-100">{v.title}</td>
                    <td className="py-2 pr-4 font-mono text-slate-300">{v.package_name ?? "-"}</td>
                    <td className="py-2 font-mono text-slate-400">{v.file_path ?? "-"}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Card>
    </div>
  );
}
