"use client";

import React, { useCallback, useEffect, useState } from "react";
import Link from "next/link";
import { apiFetch } from "@/lib/api";
import {
  BarChartCard,
  Card,
  EmptyState,
  ErrorBanner,
  LoadingState,
  StatusBadge,
} from "@/components/ui";
import { getSeverityToken } from "@shadeguard/ui/tokens";

interface OverviewResponse {
  counts: {
    projects: number;
    repositories: number;
    scans: number;
    open_findings: number;
    total_findings: number;
    dependencies: number;
    secrets_exposed: number;
  };
  by_severity: Record<string, number>;
  by_category: Record<string, number>;
  recent_scans: Array<{
    id: string;
    repository_id: string;
    status: string;
    policy_passed: boolean | null;
    summary_counts: Record<string, number>;
    started_at: string;
  }>;
}

export default function SecurityOverviewPage() {
  const [data, setData] = useState<OverviewResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await apiFetch<OverviewResponse>("/api/v1/overview");
      setData(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load overview");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  if (loading) return <LoadingState label="Loading security posture overview..." />;
  if (error) return <ErrorBanner message={error} onRetry={() => void load()} />;
  if (!data) return null;

  const statCards = [
    { label: "Projects", value: data.counts.projects },
    { label: "Authorized Repos", value: data.counts.repositories },
    { label: "Open Findings", value: data.counts.open_findings },
    { label: "Exposed Secrets", value: data.counts.secrets_exposed },
    { label: "Dependencies", value: data.counts.dependencies },
    { label: "Completed Scans", value: data.counts.scans },
  ];

  const severityItems = Object.entries(data.by_severity).map(([label, value]) => ({
    label,
    value,
    color: getSeverityToken(label).barColor,
  }));

  const categoryItems = Object.entries(data.by_category).map(([label, value]) => ({
    label,
    value,
    color: "#06b6d4",
  }));

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-bold text-slate-100">Security Overview</h1>
          <p className="text-xs text-slate-400">
            Live posture aggregated from persisted repository scans.
          </p>
        </div>
        <Link
          href="/repositories"
          className="rounded-lg bg-cyan-600 px-4 py-2 text-xs font-semibold text-white hover:bg-cyan-500"
        >
          Manage Repositories &amp; Scan
        </Link>
      </div>

      <div className="grid grid-cols-2 gap-4 md:grid-cols-3 lg:grid-cols-6">
        {statCards.map((c) => (
          <div key={c.label} className="rounded-xl border border-slate-800 bg-[#0f1623] p-4">
            <div className="text-xs text-slate-400">{c.label}</div>
            <div className="mt-1 text-2xl font-bold text-slate-100">{c.value}</div>
          </div>
        ))}
      </div>

      <div className="grid gap-6 md:grid-cols-2">
        <BarChartCard title="Open Findings by Severity" items={severityItems} />
        <BarChartCard title="Open Findings by Domain" items={categoryItems} />
      </div>

      <Card title="Recent Scans" subtitle="Most recent security scan executions">
        {data.recent_scans.length === 0 ? (
          <EmptyState
            title="No scans executed yet"
            description="Register an authorized local workspace or Git repository to run your first scan."
          />
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-slate-800 text-slate-400">
                <tr>
                  <th className="py-2 pr-4">Scan ID</th>
                  <th className="py-2 pr-4">Status</th>
                  <th className="py-2 pr-4">Findings</th>
                  <th className="py-2 pr-4">Policy Gate</th>
                  <th className="py-2">Started</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {data.recent_scans.map((s) => (
                  <tr key={s.id}>
                    <td className="py-2 pr-4 font-mono text-cyan-300">{s.id.slice(0, 8)}</td>
                    <td className="py-2 pr-4">
                      <StatusBadge status={s.status} />
                    </td>
                    <td className="py-2 pr-4 text-slate-300">
                      {s.summary_counts?.total ?? 0} total ({s.summary_counts?.critical ?? 0} critical,{" "}
                      {s.summary_counts?.high ?? 0} high)
                    </td>
                    <td className="py-2 pr-4">
                      {s.policy_passed === null ? (
                        "-"
                      ) : s.policy_passed ? (
                        <span className="text-emerald-400">Passed</span>
                      ) : (
                        <span className="text-red-400">Failed</span>
                      )}
                    </td>
                    <td className="py-2 text-slate-400">{new Date(s.started_at).toLocaleString()}</td>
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
