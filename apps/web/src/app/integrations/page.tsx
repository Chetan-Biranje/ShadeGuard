"use client";

import React, { useCallback, useEffect, useState } from "react";
import { apiFetch } from "@/lib/api";
import { Card, ErrorBanner, LoadingState } from "@/components/ui";

interface IntegrationItem {
  id: string;
  provider: string;
  name: string;
  endpoint_url: string | null;
  has_secret: boolean;
  enabled: boolean;
}

interface ScannerCap {
  id: string;
  name: string;
  external_binary: string | null;
  available: boolean;
  license: string;
}

export default function IntegrationsPage() {
  const [items, setItems] = useState<IntegrationItem[]>([]);
  const [scanners, setScanners] = useState<ScannerCap[]>([]);
  const [githubConfigured, setGithubConfigured] = useState(false);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [provider, setProvider] = useState("webhook");
  const [name, setName] = useState("");
  const [endpointUrl, setEndpointUrl] = useState("");
  const [secret, setSecret] = useState("");

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const [intRes, scanRes, ghRes] = await Promise.all([
        apiFetch<{ items: IntegrationItem[] }>("/api/v1/integrations"),
        apiFetch<{ items: ScannerCap[] }>("/api/v1/scanners"),
        apiFetch<{ configured: boolean }>("/api/v1/auth/github/status"),
      ]);
      setItems(intRes.items);
      setScanners(scanRes.items);
      setGithubConfigured(ghRes.configured);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load integrations");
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
      await apiFetch("/api/v1/integrations", {
        method: "POST",
        body: JSON.stringify({
          provider,
          name,
          endpoint_url: endpointUrl || null,
          secret: secret || null,
          enabled: true,
        }),
      });
      setName("");
      setEndpointUrl("");
      setSecret("");
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to save integration");
    }
  }

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-xl font-bold text-slate-100">Integrations</h1>
        <p className="text-xs text-slate-400">
          Scanner engine availability, GitHub OAuth status, and encrypted webhook/AI connectors.
        </p>
      </div>

      <Card title="GitHub App / OAuth Status">
        <p className="text-xs text-slate-300">
          GitHub OAuth configuration:{" "}
          <span className={githubConfigured ? "text-emerald-400" : "text-amber-300"}>
            {githubConfigured ? "Configured" : "Not configured (set SHADEGUARD_GITHUB_CLIENT_ID & SECRET)"}
          </span>
        </p>
      </Card>

      <Card title="Add Encrypted Integration">
        <form onSubmit={handleCreate} className="grid gap-3 md:grid-cols-5">
          <select
            value={provider}
            onChange={(e) => setProvider(e.target.value)}
            className="rounded-lg border border-slate-700 bg-[#090d16] px-3 py-2 text-xs text-slate-100"
          >
            <option value="webhook">Webhook</option>
            <option value="github">GitHub</option>
            <option value="ollama">Ollama</option>
            <option value="slack">Slack</option>
          </select>
          <input
            required
            value={name}
            onChange={(e) => setName(e.target.value)}
            placeholder="Integration name"
            className="rounded-lg border border-slate-700 bg-[#090d16] px-3 py-2 text-xs text-slate-100"
          />
          <input
            value={endpointUrl}
            onChange={(e) => setEndpointUrl(e.target.value)}
            placeholder="https://hooks.example.com/..."
            className="rounded-lg border border-slate-700 bg-[#090d16] px-3 py-2 text-xs text-slate-100"
          />
          <input
            type="password"
            value={secret}
            onChange={(e) => setSecret(e.target.value)}
            placeholder="Secret / token (encrypted at rest)"
            className="rounded-lg border border-slate-700 bg-[#090d16] px-3 py-2 text-xs text-slate-100"
          />
          <button
            type="submit"
            className="rounded-lg bg-cyan-600 px-4 py-2 text-xs font-semibold text-white hover:bg-cyan-500"
          >
            Save Connector
          </button>
        </form>
      </Card>

      {error && <ErrorBanner message={error} onRetry={() => void load()} />}
      {loading ? (
        <LoadingState />
      ) : (
        <>
          <Card title="Configured Connectors">
            {items.length === 0 ? (
              <p className="text-xs text-slate-400">No connectors configured yet.</p>
            ) : (
              <ul className="space-y-2 text-xs">
                {items.map((i) => (
                  <li key={i.id} className="flex justify-between rounded border border-slate-800 p-3">
                    <span>
                      <strong className="uppercase text-cyan-300">{i.provider}</strong> — {i.name}{" "}
                      {i.endpoint_url ? `(${i.endpoint_url})` : ""}
                    </span>
                    <span className="text-slate-400">{i.has_secret ? "Secret encrypted" : "No secret"}</span>
                  </li>
                ))}
              </ul>
            )}
          </Card>

          <Card title="Scanner Engine Capabilities">
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead className="border-b border-slate-800 text-slate-400">
                  <tr>
                    <th className="py-2 pr-4">Adapter</th>
                    <th className="py-2 pr-4">Binary</th>
                    <th className="py-2 pr-4">Status</th>
                    <th className="py-2">License</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/70">
                  {scanners.map((s) => (
                    <tr key={s.id}>
                      <td className="py-2 pr-4 font-medium text-slate-100">{s.name}</td>
                      <td className="py-2 pr-4 font-mono text-slate-400">{s.external_binary ?? "built-in"}</td>
                      <td className="py-2 pr-4">
                        <span className={s.available ? "text-emerald-400" : "text-amber-300"}>
                          {s.available ? "Available" : "Unavailable on host"}
                        </span>
                      </td>
                      <td className="py-2 text-slate-400">{s.license}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </Card>
        </>
      )}
    </div>
  );
}
