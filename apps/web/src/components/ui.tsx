"use client";

import React from "react";
import { AlertTriangle, Loader2, ShieldCheck } from "lucide-react";
import { getSeverityToken } from "@shadeguard/ui/tokens";

export function Card({
  title,
  subtitle,
  actions,
  children,
  className = "",
}: {
  title?: string;
  subtitle?: string;
  actions?: React.ReactNode;
  children: React.ReactNode;
  className?: string;
}) {
  return (
    <section
      className={`rounded-xl border border-slate-800 bg-[#0f1623] p-5 shadow-sm ${className}`}
    >
      {(title || actions) && (
        <div className="mb-4 flex flex-wrap items-center justify-between gap-3">
          <div>
            {title && <h2 className="text-base font-semibold text-slate-100">{title}</h2>}
            {subtitle && <p className="text-xs text-slate-400">{subtitle}</p>}
          </div>
          {actions}
        </div>
      )}
      {children}
    </section>
  );
}

export function SeverityBadge({ severity }: { severity: string }) {
  const token = getSeverityToken(severity);
  return (
    <span
      className={`inline-flex items-center rounded-md px-2 py-0.5 text-xs font-semibold uppercase tracking-wide ${token.badgeClass}`}
    >
      {token.label}
    </span>
  );
}

export function StatusBadge({ status }: { status: string }) {
  const map: Record<string, string> = {
    open: "bg-red-950/70 text-red-200 border-red-800/60",
    triaged: "bg-amber-950/70 text-amber-200 border-amber-800/60",
    false_positive: "bg-slate-800 text-slate-300 border-slate-700",
    resolved: "bg-emerald-950/70 text-emerald-200 border-emerald-800/60",
    accepted_risk: "bg-purple-950/70 text-purple-200 border-purple-800/60",
    completed: "bg-emerald-950/70 text-emerald-200 border-emerald-800/60",
    running: "bg-cyan-950/70 text-cyan-200 border-cyan-800/60",
    queued: "bg-slate-800 text-slate-300 border-slate-700",
    failed: "bg-red-950/70 text-red-200 border-red-800/60",
    approved: "bg-emerald-950/70 text-emerald-200 border-emerald-800/60",
    pending_approval: "bg-amber-950/70 text-amber-200 border-amber-800/60",
    rejected: "bg-red-950/70 text-red-200 border-red-800/60",
  };
  const cls = map[status] ?? "bg-slate-800 text-slate-300 border-slate-700";
  return (
    <span className={`inline-flex rounded-md border px-2 py-0.5 text-xs font-medium ${cls}`}>
      {status.replaceAll("_", " ")}
    </span>
  );
}

export function LoadingState({ label = "Loading ShadeGuard data..." }: { label?: string }) {
  return (
    <div
      role="status"
      aria-live="polite"
      className="flex items-center justify-center gap-3 rounded-xl border border-slate-800 bg-[#0f1623] p-10 text-sm text-slate-300"
    >
      <Loader2 className="h-5 w-5 animate-spin text-cyan-400" />
      <span>{label}</span>
    </div>
  );
}

export function ErrorBanner({
  message,
  onRetry,
}: {
  message: string;
  onRetry?: () => void;
}) {
  return (
    <div
      role="alert"
      className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-red-800/60 bg-red-950/40 p-4 text-sm text-red-200"
    >
      <div className="flex items-center gap-2">
        <AlertTriangle className="h-4 w-4 shrink-0 text-red-400" />
        <span>{message}</span>
      </div>
      {onRetry && (
        <button
          type="button"
          onClick={onRetry}
          className="rounded-md border border-red-700 px-3 py-1 text-xs font-medium hover:bg-red-900/50"
        >
          Retry
        </button>
      )}
    </div>
  );
}

export function EmptyState({
  title,
  description,
}: {
  title: string;
  description: string;
}) {
  return (
    <div className="flex flex-col items-center justify-center rounded-xl border border-dashed border-slate-800 bg-[#0b111c] p-10 text-center">
      <ShieldCheck className="mb-3 h-8 w-8 text-cyan-400/80" />
      <h3 className="text-sm font-semibold text-slate-200">{title}</h3>
      <p className="mt-1 max-w-md text-xs text-slate-400">{description}</p>
    </div>
  );
}

export function BarChartCard({
  title,
  items,
}: {
  title: string;
  items: Array<{ label: string; value: number; color?: string }>;
}) {
  const max = Math.max(1, ...items.map((i) => i.value));
  return (
    <Card title={title}>
      <div className="space-y-3">
        {items.map((item) => {
          const pct = Math.round((item.value / max) * 100);
          return (
            <div key={item.label} className="space-y-1">
              <div className="flex justify-between text-xs">
                <span className="font-medium capitalize text-slate-300">{item.label}</span>
                <span className="font-mono text-slate-400">{item.value}</span>
              </div>
              <div className="h-2 w-full overflow-hidden rounded-full bg-slate-800">
                <div
                  className="h-full rounded-full transition-all"
                  style={{
                    width: `${pct}%`,
                    backgroundColor: item.color ?? "#06b6d4",
                  }}
                />
              </div>
            </div>
          );
        })}
      </div>
    </Card>
  );
}

export function Pagination({
  total,
  limit,
  offset,
  onPageChange,
}: {
  total: number;
  limit: number;
  offset: number;
  onPageChange: (nextOffset: number) => void;
}) {
  if (total <= limit) return null;
  const page = Math.floor(offset / limit) + 1;
  const totalPages = Math.max(1, Math.ceil(total / limit));
  return (
    <div className="mt-4 flex items-center justify-between text-xs text-slate-400">
      <span>
        Page {page} of {totalPages} ({total} total)
      </span>
      <div className="flex gap-2">
        <button
          type="button"
          disabled={offset === 0}
          onClick={() => onPageChange(Math.max(0, offset - limit))}
          className="rounded border border-slate-700 px-3 py-1 disabled:opacity-40"
        >
          Previous
        </button>
        <button
          type="button"
          disabled={offset + limit >= total}
          onClick={() => onPageChange(offset + limit)}
          className="rounded border border-slate-700 px-3 py-1 disabled:opacity-40"
        >
          Next
        </button>
      </div>
    </div>
  );
}
