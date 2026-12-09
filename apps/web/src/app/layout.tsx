import React from "react";
import type { Metadata } from "next";
import "./globals.css";
import { AuthProvider } from "@/components/AuthGate";
import { AppShell } from "@/components/AppShell";

export const metadata: Metadata = {
  title: "ShadeGuard — Defensive Application Security Platform",
  description: "Secure Code. Safer Software. Unified AppSec platform by ShadeX.",
};

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en">
      <body>
        <AuthProvider>
          <AppShell>{children}</AppShell>
        </AuthProvider>
      </body>
    </html>
  );
}
