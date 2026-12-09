"use client";

import React, { useCallback, useEffect, useState } from "react";
import { Play, Trash2 } from "lucide-react";
import { apiFetch } from "@/lib/api";
import { Card, EmptyState, ErrorBanner, LoadingState } from "@/components/ui";

interface RepoItem {
  id: string;
  name: string;
  source_type: string;
  location: string;
  default_branch: string;
  authorized: boolean;
  allow_remote_ai: boolean;
  last_scanned_at: string | null;
}

export default function RepositoriesPage() {
  const [items, setItems] = useState<RepoItem[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [name, setName] = useState("");
  const [sourceType, setSourceType] = useState<"local" | "git">("local");
  const [location, setLocation] = useState("./examples/vulnerable-sample");
  const [branch, setBranch] = useState("main");
  const [authorized, setAuthorized] = useState(true);
  const [allowRemoteAi, setAllowRemoteAi] = useState(false);
  const [scanningId, setScanningId] = useState<string | null>(null);
  const [statusMessage, setStatusMessage] = useState<string | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await apiFetch<{ items: RepoItem[] }>("/api/v1/repositories");
      setItems(res.items);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load repositories");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  async function handleRegister(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    setStatusMessage(null);
    try {
      await apiFetch("/api/v1/repositories", {
        method: "POST",
        body: JSON.stringify({
          name,
          source_type: sourceType,
          location,
          default_branch: branch,
          authorized,
          allow_remote_ai: allowRemoteAi,
        }),
      });
      setName("");
      setStatusMessage("Authorized repository registered.");
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to register repository");
    }
  }

  async function handleScan(repoId: string) {
    setScanningId(repoId);
    setError(null);
    setStatusMessage(null);
    try {
      const scan = await apiFetch<{ id: string; status: string; summary_counts: Record<string, number> }>(
        "/api/v1/scans",
        {
          method: "POST",
          body: JSON.stringify({ repository_id: repoId }),
        },
      );
      setStatusMessage(
        `Scan ${scan.id.slice(0, 8)} ${scan.status} — ${scan.summary_counts?.total ?? 0} findings discovered.`,
      );
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Scan failed");
    } finally {
      setScanningId(null);
    }
  }

  async function handleDelete(repoId: string) {
    try {
      await apiFetch(`/api/v1/repositories/${repoId}`, { method: "DELETE" });
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Delete failed");
    }
  }

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-xl font-bold text-slate-100">Repositories</h1>
        <p className="text-xs text-slate-400">
          Register explicitly authorized local workspaces or SSRF-validated Git URLs and trigger security scans.
        </p>
      </div>

      <Card title="Register Authorized Repository">
        <form onSubmit={handleRegister} className="space-y-3">
          <div className="grid gap-3 md:grid-cols-4">
            <input
              required
              value={name}
              onChange={(e) => setName(e.target.value)}
              placeholder="Repository name"
              className="rounded-lg border border-slate-700 bg-[#090d16] px-3 py-2 text-xs text-slate-100"
            />
            <select
              value={sourceType}
              onChange={(e) => setSourceType(e.target.value as "local" | "git")}
              className="rounded-lg border border-slate-700 bg-[#090d16] px-3 py-2 text-xs text-slate-100"
            >
              <option value="local">Local Workspace</option>
              <option value="git">Git URL (HTTPS)</option>
            </select>
            <input
              required
              value={location}
              onChange={(e) => setLocation(e.target.value)}
              placeholder="Local path or https://github.com/org/repo"
              className="rounded-lg border border-slate-700 bg-[#090d16] px-3 py-2 text-xs text-slate-100"
            />
            <input
              value={branch}
              onChange={(e) => setBranch(e.target.value)}
              placeholder="Branch (main)"
              className="rounded-lg border border-slate-700 bg-[#090d16] px-3 py-2 text-xs text-slate-100"
            />
          </div>
          <div className="flex flex-wrap items-center justify-between gap-4">
            <div className="flex flex-wrap gap-5 text-xs text-slate-300">
              <label className="flex items-center gap-2">
                <input
                  type="checkbox"
                  checked={authorized}
                  onChange={(e) => setAuthorized(e.target.checked)}
                />
                I own or am explicitly authorized to scan this target
              </label>
              <label className="flex items-center gap-2">
                <input
                  type="checkbox"
                  checked={allowRemoteAi}
                  onChange={(e) => setAllowRemoteAi(e.target.checked)}
                />
                Allow remote cloud AI analysis (off by default)
              </label>
            </div>
            <button
              type="submit"
              className="rounded-lg bg-cyan-600 px-4 py-2 text-xs font-semibold text-white hover:bg-cyan-500"
            >
              Register Repository
            </button>
          </div>
        </form>
      </Card>

      {statusMessage && (
        <div className="rounded-xl border border-emerald-800/70 bg-emerald-950/40 p-3 text-xs text-emerald-200">
          {statusMessage}
        </div>
      )}
      {error && <ErrorBanner message={error} onRetry={() => void load()} />}

      {loading ? (
        <LoadingState />
      ) : items.length === 0 ? (
        <EmptyState
          title="No repositories registered"
          description="Register an authorized local directory (such as ./examples/vulnerable-sample) to start scanning."
        />
      ) : (
        <Card>
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-slate-800 text-slate-400">
                <tr>
                  <th className="py-3 pr-4">Name</th>
                  <th className="py-3 pr-4">Source</th>
                  <th className="py-3 pr-4">Location</th>
                  <th className="py-3 pr-4">Last Scan</th>
                  <th className="py-3">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {items.map((r) => (
                  <tr key={r.id}>
                    <td className="py-3 pr-4 font-medium text-slate-100">{r.name}</td>
                    <td className="py-3 pr-4 uppercase text-slate-400">{r.source_type}</td>
                    <td className="py-3 pr-4 font-mono text-slate-300">{r.location}</td>
                    <td className="py-3 pr-4 text-slate-400">
                      {r.last_scanned_at ? new Date(r.last_scanned_at).toLocaleString() : "Never"}
                    </td>
                    <td className="py-3">
                      <div className="flex items-center gap-2">
                        <button
                          type="button"
                          disabled={scanningId === r.id}
                          onClick={() => void handleScan(r.id)}
                          className="inline-flex items-center gap-1.5 rounded bg-cyan-600 px-3 py-1.5 text-xs font-semibold text-white hover:bg-cyan-500 disabled:opacity-50"
                        >
                          <Play className="h-3.5 w-3.5" />
                          {scanningId === r.id ? "Scanning..." : "Run Scan"}
                        </button>
                        <button
                          type="button"
                          aria-label={`Delete ${r.name}`}
                          onClick={() => void handleDelete(r.id)}
                          className="rounded border border-slate-700 p-1.5 text-slate-400 hover:border-red-700 hover:text-red-300"
                        >
                          <Trash2 className="h-3.5 w-3.5" />
                        </button>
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
