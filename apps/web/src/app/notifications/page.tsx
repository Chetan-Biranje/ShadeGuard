"use client";

import React, { useCallback, useEffect, useState } from "react";
import { apiFetch } from "@/lib/api";
import { Card, EmptyState, ErrorBanner, LoadingState, SeverityBadge } from "@/components/ui";

interface NotificationItem {
  id: string;
  severity: string;
  title: string;
  message: string;
  is_read: boolean;
  created_at: string;
}

export default function NotificationsPage() {
  const [items, setItems] = useState<NotificationItem[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await apiFetch<{ items: NotificationItem[] }>("/api/v1/notifications");
      setItems(res.items);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load notifications");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  async function markRead(id: string) {
    try {
      await apiFetch(`/api/v1/notifications/${id}/read`, { method: "POST" });
      setItems((prev) => prev.map((n) => (n.id === id ? { ...n, is_read: true } : n)));
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to mark read");
    }
  }

  return (
    <div className="space-y-5">
      <div>
        <h1 className="text-xl font-bold text-slate-100">Notifications</h1>
        <p className="text-xs text-slate-400">Policy failures, exposed secret alerts, and scan notifications.</p>
      </div>
      {error && <ErrorBanner message={error} onRetry={() => void load()} />}
      {loading ? (
        <LoadingState />
      ) : items.length === 0 ? (
        <EmptyState title="No notifications" description="Alerts appear here when policy gates trigger." />
      ) : (
        <div className="space-y-3">
          {items.map((n) => (
            <Card
              key={n.id}
              title={n.title}
              subtitle={new Date(n.created_at).toLocaleString()}
              actions={
                <div className="flex items-center gap-2">
                  <SeverityBadge severity={n.severity} />
                  {!n.is_read && (
                    <button
                      type="button"
                      onClick={() => void markRead(n.id)}
                      className="rounded border border-slate-700 px-2.5 py-1 text-xs text-slate-200 hover:border-cyan-500"
                    >
                      Mark Read
                    </button>
                  )}
                </div>
              }
            >
              <p className="text-xs text-slate-300">{n.message}</p>
            </Card>
          ))}
        </div>
      )}
    </div>
  );
}
