import type { Metadata } from "next";
import { headers } from "next/headers";
import Link from "next/link";
import type { ReactNode } from "react";
import "./globals.css";

export const metadata: Metadata = {
  title: "DriftGuard Operator Console",
  description:
    "Zero-downtime migration verification, semantic drift inspection, and cutover control console.",
};

export const dynamic = "force-dynamic";

export default async function RootLayout({
  children,
}: Readonly<{ children: ReactNode }>) {
  // Reading x-nonce signals Next.js to bind the per-request CSP nonce dynamically.
  const reqHeaders = await headers();
  const nonce = reqHeaders.get("x-nonce") ?? undefined;

  return (
    <html lang="en" className="dark" data-csp-nonce={nonce ? "active" : undefined}>
      <body className="min-h-screen bg-[#090c12] text-[#e6edf7] antialiased">
        <header className="sticky top-0 z-30 border-b border-[#1f2a3d] bg-[#0b0f17]/95 backdrop-blur">
          <div className="mx-auto flex h-14 max-w-7xl items-center justify-between px-4 sm:px-6">
            <div className="flex items-center gap-6">
              <Link
                href="/"
                className="flex items-center gap-2.5 font-semibold tracking-tight text-slate-100 hover:text-white"
              >
                <span className="inline-flex h-6 w-6 items-center justify-center rounded bg-sky-500/20 text-xs font-bold text-sky-300 ring-1 ring-inset ring-sky-500/40">
                  DG
                </span>
                <span>DriftGuard</span>
                <span className="rounded bg-slate-800 px-1.5 py-0.5 text-[10px] font-medium uppercase tracking-wider text-slate-300">
                  Console
                </span>
              </Link>
              <nav aria-label="Primary" className="flex items-center gap-4 text-sm">
                <Link
                  href="/"
                  className="text-slate-300 transition-colors hover:text-white"
                >
                  Migrations
                </Link>
              </nav>
            </div>
            <div className="text-xs text-slate-400">
              Single-tenant operator workspace
            </div>
          </div>
        </header>
        <main className="mx-auto max-w-7xl px-4 py-6 sm:px-6">{children}</main>
      </body>
    </html>
  );
}
