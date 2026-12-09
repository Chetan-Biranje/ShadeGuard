"use client";

import React, { createContext, useCallback, useContext, useEffect, useState } from "react";
import { Shield } from "lucide-react";
import { apiFetch, getStoredToken, setStoredToken } from "@/lib/api";

export interface AuthUser {
  id: string;
  tenant_id: string;
  email: string;
  username: string;
  role: string;
  auth_provider: string;
}

interface AuthCtxValue {
  user: AuthUser | null;
  loading: boolean;
  logout: () => void;
  refresh: () => Promise<void>;
}

const AuthCtx = createContext<AuthCtxValue>({
  user: null,
  loading: true,
  logout: () => {},
  refresh: async () => {},
});

export function useAuth() {
  return useContext(AuthCtx);
}

export function AuthProvider({ children }: { children: React.ReactNode }) {
  const [user, setUser] = useState<AuthUser | null>(null);
  const [loading, setLoading] = useState(true);
  const [mode, setMode] = useState<"login" | "register">("login");
  const [email, setEmail] = useState("");
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [tenantName, setTenantName] = useState("ShadeX");
  const [error, setError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);

  const refresh = useCallback(async () => {
    const token = getStoredToken();
    if (!token) {
      setUser(null);
      setLoading(false);
      return;
    }
    try {
      const res = await apiFetch<{ user: AuthUser }>("/api/v1/auth/me");
      setUser(res.user);
    } catch {
      setStoredToken(null);
      setUser(null);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void refresh();
  }, [refresh]);

  const logout = () => {
    setStoredToken(null);
    setUser(null);
    void apiFetch("/api/v1/auth/logout", { method: "POST" }).catch(() => {});
  };

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    setSubmitting(true);
    try {
      const endpoint = mode === "login" ? "/api/v1/auth/login" : "/api/v1/auth/register";
      const body =
        mode === "login"
          ? { email, password }
          : { email, username, password, tenant_name: tenantName };
      const res = await apiFetch<{ access_token: string; user: AuthUser }>(endpoint, {
        method: "POST",
        body: JSON.stringify(body),
      });
      setStoredToken(res.access_token);
      setUser(res.user);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Authentication failed");
    } finally {
      setSubmitting(false);
    }
  }

  if (loading) {
    return (
      <div className="flex min-h-screen items-center justify-center bg-[#090d16] text-slate-300">
        Loading ShadeGuard session...
      </div>
    );
  }

  if (!user) {
    return (
      <div className="flex min-h-screen items-center justify-center bg-[#090d16] p-6">
        <div className="w-full max-w-md rounded-2xl border border-slate-800 bg-[#0f1623] p-8 shadow-xl">
          <div className="mb-6 flex items-center gap-3">
            <div className="flex h-10 w-10 items-center justify-center rounded-xl bg-cyan-500/10 text-cyan-400">
              <Shield className="h-6 w-6" />
            </div>
            <div>
              <h1 className="text-xl font-bold text-slate-100">ShadeGuard</h1>
              <p className="text-xs text-slate-400">Secure Code. Safer Software.</p>
            </div>
          </div>

          <div className="mb-5 flex rounded-lg border border-slate-800 bg-[#090d16] p-1 text-xs">
            <button
              type="button"
              onClick={() => setMode("login")}
              className={`flex-1 rounded-md py-2 font-medium ${mode === "login" ? "bg-cyan-600 text-white" : "text-slate-400"}`}
            >
              Sign In
            </button>
            <button
              type="button"
              onClick={() => setMode("register")}
              className={`flex-1 rounded-md py-2 font-medium ${mode === "register" ? "bg-cyan-600 text-white" : "text-slate-400"}`}
            >
              Create Account
            </button>
          </div>

          {error && (
            <div role="alert" className="mb-4 rounded-lg border border-red-800/70 bg-red-950/50 p-3 text-xs text-red-200">
              {error}
            </div>
          )}

          <form onSubmit={handleSubmit} className="space-y-4">
            <div>
              <label className="mb-1 block text-xs font-medium text-slate-300">Email</label>
              <input
                type="email"
                required
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                placeholder="engineer@shadex.dev"
                className="w-full rounded-lg border border-slate-700 bg-[#090d16] px-3 py-2 text-sm text-slate-100 focus:border-cyan-500 focus:outline-none"
              />
            </div>

            {mode === "register" && (
              <>
                <div>
                  <label className="mb-1 block text-xs font-medium text-slate-300">Username</label>
                  <input
                    type="text"
                    required
                    value={username}
                    onChange={(e) => setUsername(e.target.value)}
                    placeholder="appsec-lead"
                    className="w-full rounded-lg border border-slate-700 bg-[#090d16] px-3 py-2 text-sm text-slate-100 focus:border-cyan-500 focus:outline-none"
                  />
                </div>
                <div>
                  <label className="mb-1 block text-xs font-medium text-slate-300">Organization / Tenant</label>
                  <input
                    type="text"
                    required
                    value={tenantName}
                    onChange={(e) => setTenantName(e.target.value)}
                    className="w-full rounded-lg border border-slate-700 bg-[#090d16] px-3 py-2 text-sm text-slate-100 focus:border-cyan-500 focus:outline-none"
                  />
                </div>
              </>
            )}

            <div>
              <label className="mb-1 block text-xs font-medium text-slate-300">Password</label>
              <input
                type="password"
                required
                minLength={8}
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                placeholder="Minimum 8 characters"
                className="w-full rounded-lg border border-slate-700 bg-[#090d16] px-3 py-2 text-sm text-slate-100 focus:border-cyan-500 focus:outline-none"
              />
            </div>

            <button
              type="submit"
              disabled={submitting}
              className="w-full rounded-lg bg-cyan-600 px-4 py-2.5 text-sm font-semibold text-white hover:bg-cyan-500 disabled:opacity-50"
            >
              {submitting ? "Authenticating..." : mode === "login" ? "Sign In" : "Register & Initialize Workspace"}
            </button>
          </form>
        </div>
      </div>
    );
  }

  return <AuthCtx.Provider value={{ user, loading, logout, refresh }}>{children}</AuthCtx.Provider>;
}
