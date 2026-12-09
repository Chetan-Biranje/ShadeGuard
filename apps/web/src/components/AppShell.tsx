"use client";

import React, { useState } from "react";
import Link from "next/link";
import { usePathname } from "next/navigation";
import {
  Activity,
  Bell,
  Bot,
  Box,
  Bug,
  FileCode,
  FileText,
  FolderGit2,
  FolderKanban,
  History,
  KeyRound,
  Layers,
  LogOut,
  Menu,
  Package,
  Plug,
  Scale,
  Settings,
  Shield,
  ShieldCheck,
  Users,
  X,
} from "lucide-react";
import { useAuth } from "@/components/AuthGate";

const NAV_ITEMS = [
  { href: "/", label: "Security Overview", icon: Activity },
  { href: "/projects", label: "Projects", icon: FolderKanban },
  { href: "/repositories", label: "Repositories", icon: FolderGit2 },
  { href: "/vulnerabilities", label: "Vulnerabilities", icon: Bug },
  { href: "/dependencies", label: "Dependencies", icon: Package },
  { href: "/secrets", label: "Exposed Secrets", icon: KeyRound },
  { href: "/containers", label: "Container Security", icon: Box },
  { href: "/infrastructure", label: "Infrastructure Security", icon: Layers },
  { href: "/sbom", label: "SBOM Explorer", icon: FileCode },
  { href: "/licenses", label: "License Compliance", icon: Scale },
  { href: "/policies", label: "Security Policies", icon: ShieldCheck },
  { href: "/ai-assistant", label: "AI Assistant", icon: Bot },
  { href: "/scans", label: "Scan History", icon: History },
  { href: "/reports", label: "Reports", icon: FileText },
  { href: "/notifications", label: "Notifications", icon: Bell },
  { href: "/integrations", label: "Integrations", icon: Plug },
  { href: "/audit-logs", label: "Audit Logs", icon: Shield },
  { href: "/users", label: "User Management", icon: Users },
  { href: "/settings", label: "Settings", icon: Settings },
];

export function AppShell({ children }: { children: React.ReactNode }) {
  const pathname = usePathname();
  const { user, logout } = useAuth();
  const [open, setOpen] = useState(false);

  return (
    <div className="flex min-h-screen bg-[#090d16] text-slate-100">
      <aside
        className={`fixed inset-y-0 left-0 z-40 w-64 transform border-r border-slate-800 bg-[#0c121e] transition-transform lg:static lg:translate-x-0 ${
          open ? "translate-x-0" : "-translate-x-full"
        }`}
      >
        <div className="flex h-16 items-center justify-between border-b border-slate-800 px-5">
          <Link href="/" className="flex items-center gap-2.5">
            <Shield className="h-6 w-6 text-cyan-400" />
            <div>
              <div className="text-sm font-bold tracking-wide text-slate-100">ShadeGuard</div>
              <div className="text-[10px] text-slate-400">by ShadeX</div>
            </div>
          </Link>
          <button
            type="button"
            aria-label="Close navigation"
            onClick={() => setOpen(false)}
            className="text-slate-400 lg:hidden"
          >
            <X className="h-5 w-5" />
          </button>
        </div>

        <nav aria-label="Primary Navigation" className="h-[calc(100vh-8.5rem)] overflow-y-auto p-3">
          <ul className="space-y-0.5">
            {NAV_ITEMS.map((item) => {
              const Icon = item.icon;
              const active = pathname === item.href;
              return (
                <li key={item.href}>
                  <Link
                    href={item.href}
                    onClick={() => setOpen(false)}
                    className={`flex items-center gap-2.5 rounded-lg px-3 py-2 text-xs font-medium transition-colors ${
                      active
                        ? "bg-cyan-500/15 text-cyan-300 border border-cyan-500/30"
                        : "text-slate-400 hover:bg-slate-800/60 hover:text-slate-200"
                    }`}
                  >
                    <Icon className="h-4 w-4 shrink-0" />
                    <span>{item.label}</span>
                  </Link>
                </li>
              );
            })}
          </ul>
        </nav>

        <div className="border-t border-slate-800 p-3">
          <div className="flex items-center justify-between rounded-lg bg-[#090d16] px-3 py-2">
            <div className="min-w-0">
              <div className="truncate text-xs font-medium text-slate-200">{user?.username}</div>
              <div className="truncate text-[11px] uppercase text-cyan-400">{user?.role}</div>
            </div>
            <button
              type="button"
              onClick={logout}
              title="Sign out"
              aria-label="Sign out"
              className="rounded p-1.5 text-slate-400 hover:bg-slate-800 hover:text-red-300"
            >
              <LogOut className="h-4 w-4" />
            </button>
          </div>
        </div>
      </aside>

      <div className="flex flex-1 flex-col min-w-0">
        <header className="flex h-16 items-center justify-between border-b border-slate-800 bg-[#0c121e]/80 px-6">
          <div className="flex items-center gap-3">
            <button
              type="button"
              aria-label="Open navigation"
              onClick={() => setOpen(true)}
              className="rounded p-1.5 text-slate-400 hover:bg-slate-800 lg:hidden"
            >
              <Menu className="h-5 w-5" />
            </button>
            <span className="text-xs font-medium text-slate-400">
              Defensive Application Security Platform — Authorized Workspaces Only
            </span>
          </div>
          <span className="rounded-full border border-emerald-700/60 bg-emerald-950/60 px-3 py-1 text-[11px] font-medium text-emerald-300">
            Secure Code. Safer Software.
          </span>
        </header>
        <main className="flex-1 p-6">{children}</main>
      </div>
    </div>
  );
}
