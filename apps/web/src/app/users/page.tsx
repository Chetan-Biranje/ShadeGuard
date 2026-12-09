"use client";

import React, { useCallback, useEffect, useState } from "react";
import { apiFetch } from "@/lib/api";
import { Card, ErrorBanner, LoadingState } from "@/components/ui";

interface UserRow {
  id: string;
  email: string;
  username: string;
  role: string;
  auth_provider: string;
  is_active: boolean;
}

const ROLES = ["admin", "security_engineer", "developer", "viewer"];

export default function UserManagementPage() {
  const [items, setItems] = useState<UserRow[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await apiFetch<{ items: UserRow[] }>("/api/v1/users");
      setItems(res.items);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load users (Admin or Security Engineer role required)");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  async function updateRole(userId: string, role: string) {
    setError(null);
    try {
      await apiFetch(`/api/v1/users/${userId}/role`, {
        method: "PATCH",
        body: JSON.stringify({ role }),
      });
      setItems((prev) => prev.map((u) => (u.id === userId ? { ...u, role } : u)));
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to update role");
    }
  }

  return (
    <div className="space-y-5">
      <div>
        <h1 className="text-xl font-bold text-slate-100">User Management</h1>
        <p className="text-xs text-slate-400">Tenant members and role-based access control (RBAC).</p>
      </div>
      {error && <ErrorBanner message={error} onRetry={() => void load()} />}
      {loading ? (
        <LoadingState />
      ) : (
        <Card>
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-slate-800 text-slate-400">
                <tr>
                  <th className="py-2 pr-4">Username</th>
                  <th className="py-2 pr-4">Email</th>
                  <th className="py-2 pr-4">Provider</th>
                  <th className="py-2">Role</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {items.map((u) => (
                  <tr key={u.id}>
                    <td className="py-3 pr-4 font-medium text-slate-100">{u.username}</td>
                    <td className="py-3 pr-4 text-slate-300">{u.email}</td>
                    <td className="py-3 pr-4 uppercase text-slate-400">{u.auth_provider}</td>
                    <td className="py-3">
                      <select
                        aria-label={`Role for ${u.username}`}
                        value={u.role}
                        onChange={(e) => void updateRole(u.id, e.target.value)}
                        className="rounded border border-slate-700 bg-[#090d16] px-2 py-1 text-xs text-slate-200"
                      >
                        {ROLES.map((r) => (
                          <option key={r} value={r}>
                            {r}
                          </option>
                        ))}
                      </select>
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
