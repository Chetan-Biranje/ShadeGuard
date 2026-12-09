export const severityTokens: Record<
  string,
  { label: string; badgeClass: string; barColor: string }
> = {
  critical: {
    label: "Critical",
    badgeClass: "bg-red-950/80 text-red-200 border border-red-700/60",
    barColor: "#ef4444",
  },
  high: {
    label: "High",
    badgeClass: "bg-orange-950/80 text-orange-200 border border-orange-700/60",
    barColor: "#f97316",
  },
  medium: {
    label: "Medium",
    badgeClass: "bg-amber-950/80 text-amber-200 border border-amber-700/60",
    barColor: "#eab308",
  },
  low: {
    label: "Low",
    badgeClass: "bg-sky-950/80 text-sky-200 border border-sky-700/60",
    barColor: "#38bdf8",
  },
  info: {
    label: "Info",
    badgeClass: "bg-slate-800 text-slate-300 border border-slate-600/60",
    barColor: "#94a3b8",
  },
};

export function getSeverityToken(severity: string) {
  return severityTokens[severity.toLowerCase()] ?? severityTokens.info;
}
