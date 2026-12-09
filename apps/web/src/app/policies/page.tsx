"use client";

import React, { useCallback, useEffect, useState } from "react";
import { apiFetch } from "@/lib/api";
import { Card, ErrorBanner, LoadingState } from "@/components/ui";

interface PolicyItem {
  id: string;
  name: string;
  description: string;
  enabled: boolean;
  max_critical: number;
  max_high: number;
  block_secrets: boolean;
  blocked_licenses: string[];
}

export default function SecurityPoliciesPage() {
  const [items, setItems] = useState<PolicyItem[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [name, setName] = useState("");
  const [maxCritical, setMaxCritical] = useState(0);
  const [maxHigh, setMaxHigh] = useState(5);
  const [blockedLicenses, setBlockedLicenses] = useState("GPL-3.0, AGPL-3.0");

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await apiFetch<{ items: PolicyItem[] }>("/api/v1/policies");
      setItems(res.items);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load policies");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  async function handleCreate(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    try {
      await apiFetch("/api/v1/policies", {
        method: "POST",
        body: JSON.stringify({
          name,
          max_critical: Number(maxCritical),
          max_high: Number(maxHigh),
          block_secrets: true,
          blocked_licenses: blockedLicenses
            .split(",")
            .map((s) => s.trim())
            .filter(Boolean),
        }),
      });
      setName("");
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to create policy");
    }
  }

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-xl font-bold text-slate-100">Security Policies</h1>
        <p className="text-xs text-slate-400">Configure severity thresholds, secret blocking, and license gates.</p>
      </div>

      <Card title="Create Policy Gate">
        <form onSubmit={handleCreate} className="grid gap-3 md:grid-cols-5">
          <input
            required
            value={name}
            onChange={(e) => setName(e.target.value)}
            placeholder="Policy name"
            className="rounded-lg border border-slate-700 bg-[#090d16] px-3 py-2 text-xs text-slate-100"
          />
          <input
            type="number"
            min={0}
            value={maxCritical}
            onChange={(e) => setMaxCritical(Number(e.target.value))}
            aria-label="Max critical"
            placeholder="Max critical"
            className="rounded-lg border border-slate-700 bg-[#090d16] px-3 py-2 text-xs text-slate-100"
          />
          <input
            type="number"
            min={0}
            value={maxHigh}
            onChange={(e) => setMaxHigh(Number(e.target.value))}
            aria-label="Max high"
            placeholder="Max high"
            className="rounded-lg border border-slate-700 bg-[#090d16] px-3 py-2 text-xs text-slate-100"
          />
          <input
            value={blockedLicenses}
            onChange={(e) => setBlockedLicenses(e.target.value)}
            placeholder="GPL-3.0, AGPL-3.0"
            className="rounded-lg border border-slate-700 bg-[#090d16] px-3 py-2 text-xs text-slate-100"
          />
          <button
            type="submit"
            className="rounded-lg bg-cyan-600 px-4 py-2 text-xs font-semibold text-white hover:bg-cyan-500"
          >
            Add Policy
          </button>
        </form>
      </Card>

      {error && <ErrorBanner message={error} onRetry={() => void load()} />}
      {loading ? (
        <LoadingState />
      ) : (
        <div className="grid gap-4 md:grid-cols-2">
          {items.map((p) => (
            <Card key={p.id} title={p.name} subtitle={p.enabled ? "Active Gate" : "Disabled"}>
              <div className="space-y-1 text-xs text-slate-300">
                <div>Max Critical: {p.max_critical}</div>
                <div>Max High: {p.max_high}</div>
                <div>Block Secrets: {p.block_secrets ? "Yes" : "No"}</div>
                <div>Blocked Licenses: {p.blocked_licenses.join(", ") || "None"}</div>
              </div>
            </Card>
          ))}
        </div>
      )}
    </div>
  );
}
