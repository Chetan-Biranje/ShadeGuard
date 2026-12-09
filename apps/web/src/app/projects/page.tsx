"use client";

import React, { useCallback, useEffect, useState } from "react";
import { apiFetch } from "@/lib/api";
import { Card, EmptyState, ErrorBanner, LoadingState } from "@/components/ui";

interface ProjectItem {
  id: string;
  name: string;
  description: string;
  criticality: string;
  repository_count: number;
  created_at: string;
}

export default function ProjectsPage() {
  const [items, setItems] = useState<ProjectItem[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [name, setName] = useState("");
  const [description, setDescription] = useState("");
  const [criticality, setCriticality] = useState("medium");
  const [saving, setSaving] = useState(false);

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await apiFetch<{ items: ProjectItem[] }>("/api/v1/projects");
      setItems(res.items);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load projects");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  async function handleCreate(e: React.FormEvent) {
    e.preventDefault();
    setSaving(true);
    setError(null);
    try {
      await apiFetch("/api/v1/projects", {
        method: "POST",
        body: JSON.stringify({ name, description, criticality }),
      });
      setName("");
      setDescription("");
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to create project");
    } finally {
      setSaving(false);
    }
  }

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-xl font-bold text-slate-100">Projects</h1>
        <p className="text-xs text-slate-400">Group authorized repositories by application or business criticality.</p>
      </div>

      <Card title="Create Project">
        <form onSubmit={handleCreate} className="grid gap-3 md:grid-cols-4">
          <input
            required
            value={name}
            onChange={(e) => setName(e.target.value)}
            placeholder="Project name"
            className="rounded-lg border border-slate-700 bg-[#090d16] px-3 py-2 text-xs text-slate-100"
          />
          <input
            value={description}
            onChange={(e) => setDescription(e.target.value)}
            placeholder="Description"
            className="rounded-lg border border-slate-700 bg-[#090d16] px-3 py-2 text-xs text-slate-100"
          />
          <select
            value={criticality}
            onChange={(e) => setCriticality(e.target.value)}
            className="rounded-lg border border-slate-700 bg-[#090d16] px-3 py-2 text-xs text-slate-100"
          >
            <option value="low">Low Criticality</option>
            <option value="medium">Medium Criticality</option>
            <option value="high">High Criticality</option>
            <option value="critical">Critical Tier</option>
          </select>
          <button
            type="submit"
            disabled={saving}
            className="rounded-lg bg-cyan-600 px-4 py-2 text-xs font-semibold text-white hover:bg-cyan-500 disabled:opacity-50"
          >
            {saving ? "Creating..." : "Create Project"}
          </button>
        </form>
      </Card>

      {error && <ErrorBanner message={error} onRetry={() => void load()} />}
      {loading ? (
        <LoadingState />
      ) : items.length === 0 ? (
        <EmptyState title="No projects yet" description="Create your first project above to organize repositories." />
      ) : (
        <div className="grid gap-4 md:grid-cols-2 lg:grid-cols-3">
          {items.map((p) => (
            <Card key={p.id} title={p.name} subtitle={`Tier: ${p.criticality.toUpperCase()}`}>
              <p className="text-xs text-slate-400">{p.description || "No description provided."}</p>
              <div className="mt-4 text-xs text-cyan-300">{p.repository_count} repositories</div>
            </Card>
          ))}
        </div>
      )}
    </div>
  );
}
