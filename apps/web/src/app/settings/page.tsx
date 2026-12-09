"use client";

import React, { useCallback, useEffect, useState } from "react";
import { apiFetch } from "@/lib/api";
import { Card, ErrorBanner, LoadingState } from "@/components/ui";

interface SettingsData {
  tenant_name: string;
  allow_remote_ai: boolean;
  allowed_scan_roots: string[];
  ollama_base_url: string;
  ollama_model: string;
  celery_enabled: boolean;
  rate_limit_per_minute: number;
}

export default function SettingsPage() {
  const [data, setData] = useState<SettingsData | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await apiFetch<SettingsData>("/api/v1/settings");
      setData(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load settings");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  async function toggleRemoteAi() {
    if (!data) return;
    setSaving(true);
    setError(null);
    try {
      const res = await apiFetch<{ allow_remote_ai: boolean }>("/api/v1/settings", {
        method: "PATCH",
        body: JSON.stringify({ allow_remote_ai: !data.allow_remote_ai }),
      });
      setData({ ...data, allow_remote_ai: res.allow_remote_ai });
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to update setting (Admin role required)");
    } finally {
      setSaving(false);
    }
  }

  return (
    <div className="space-y-5">
      <div>
        <h1 className="text-xl font-bold text-slate-100">Settings</h1>
        <p className="text-xs text-slate-400">Tenant AI privacy boundaries, authorized scan roots, and runtime defaults.</p>
      </div>
      {error && <ErrorBanner message={error} onRetry={() => void load()} />}
      {loading ? (
        <LoadingState />
      ) : (
        data && (
          <div className="grid gap-5 md:grid-cols-2">
            <Card title="AI Privacy Guardrails">
              <div className="space-y-3 text-xs text-slate-300">
                <div>
                  Tenant: <strong className="text-slate-100">{data.tenant_name}</strong>
                </div>
                <div>
                  Local Ollama Endpoint: <code className="text-cyan-300">{data.ollama_base_url}</code> ({data.ollama_model})
                </div>
                <div className="flex items-center justify-between rounded-lg border border-slate-800 p-3">
                  <span>Allow remote cloud AI transmission (when repo also opts in)</span>
                  <button
                    type="button"
                    disabled={saving}
                    onClick={() => void toggleRemoteAi()}
                    className={`rounded px-3 py-1 font-semibold ${
                      data.allow_remote_ai ? "bg-amber-700 text-white" : "bg-slate-800 text-slate-300"
                    }`}
                  >
                    {data.allow_remote_ai ? "Enabled" : "Disabled"}
                  </button>
                </div>
              </div>
            </Card>

            <Card title="Security & Worker Runtime">
              <div className="space-y-2 text-xs text-slate-300">
                <div>
                  Rate Limit: <strong>{data.rate_limit_per_minute}</strong> req/min
                </div>
                <div>
                  Async Celery Worker: <strong>{data.celery_enabled ? "Enabled (Redis)" : "In-process sync"}</strong>
                </div>
                <div>
                  <div className="mb-1 text-slate-400">Authorized Scan Roots:</div>
                  <ul className="space-y-1 font-mono text-[11px] text-cyan-300">
                    {data.allowed_scan_roots.map((r) => (
                      <li key={r}>{r}</li>
                    ))}
                  </ul>
                </div>
              </div>
            </Card>
          </div>
        )
      )}
    </div>
  );
}
