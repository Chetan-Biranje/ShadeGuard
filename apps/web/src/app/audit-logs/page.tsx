"use client";

import React, { useCallback, useEffect, useState } from "react";
import { apiFetch } from "@/lib/api";
import { Card, EmptyState, ErrorBanner, LoadingState, Pagination } from "@/components/ui";

interface AuditItem {
  id: string;
  actor_email: string | null;
  action: string;
  resource_type: string;
  resource_id: string | null;
  ip_address: string | null;
  created_at: string;
}

export default function AuditLogsPage() {
  const [items, setItems] = useState<AuditItem[]>([]);
  const [total, setTotal] = useState(0);
  const [offset, setOffset] = useState(0);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const limit = 30;

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await apiFetch<{ items: AuditItem[]; total: number }>(
        `/api/v1/audit-logs?limit=${limit}&offset=${offset}`,
      );
      setItems(res.items);
      setTotal(res.total);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load audit logs");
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
        <h1 className="text-xl font-bold text-slate-100">Audit Logs</h1>
        <p className="text-xs text-slate-400">Immutable record of authentication, policy, scan, and AI approval events.</p>
      </div>
      {error && <ErrorBanner message={error} onRetry={() => void load()} />}
      {loading ? (
        <LoadingState />
      ) : items.length === 0 ? (
        <EmptyState title="No audit events" description="Actions are logged automatically." />
      ) : (
        <Card>
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-slate-800 text-slate-400">
                <tr>
                  <th className="py-2 pr-4">Timestamp</th>
                  <th className="py-2 pr-4">Actor</th>
                  <th className="py-2 pr-4">Action</th>
                  <th className="py-2 pr-4">Resource</th>
                  <th className="py-2">IP</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {items.map((a) => (
                  <tr key={a.id}>
                    <td className="py-2.5 pr-4 text-slate-400">{new Date(a.created_at).toLocaleString()}</td>
                    <td className="py-2.5 pr-4 text-slate-200">{a.actor_email ?? "system"}</td>
                    <td className="py-2.5 pr-4 font-mono text-cyan-300">{a.action}</td>
                    <td className="py-2.5 pr-4 text-slate-300">
                      {a.resource_type} {a.resource_id ? `(${a.resource_id.slice(0, 8)})` : ""}
                    </td>
                    <td className="py-2.5 font-mono text-slate-400">{a.ip_address ?? "-"}</td>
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
