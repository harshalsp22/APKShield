import type { Metadata } from "next";
import Link from "next/link";
import "./globals.css";

export const metadata: Metadata = {
  title: "APKShield | Real-Time Digital Payments Fraud Defence",
  description: "From fake banking APKs to mule accounts — sub-200ms explainable, vernacular, privacy-preserving defence.",
  manifest: "/manifest.webmanifest",
};

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en">
      <body className="min-h-screen bg-[#090d16] text-slate-100 antialiased">
        <header className="sticky top-0 z-30 border-b border-slate-800/80 bg-[#090d16]/90 backdrop-blur">
          <div className="mx-auto flex max-w-7xl items-center justify-between px-4 py-3">
            <div className="flex items-center gap-3">
              <div className="flex h-9 w-9 items-center justify-center rounded-lg bg-gradient-to-br from-emerald-500 to-cyan-600 font-bold text-slate-950">
                AS
              </div>
              <div>
                <div className="flex items-center gap-2">
                  <span className="text-base font-bold tracking-tight text-white">APKShield</span>
                  <span className="rounded-full bg-emerald-500/15 px-2 py-0.5 text-[10px] font-semibold uppercase tracking-wider text-emerald-300 ring-1 ring-emerald-500/30">
                    Track 1 • Real-Time
                  </span>
                </div>
                <p className="text-xs text-slate-400">Fake App → Account Takeover → Mule Ring → 5-Day RBI Rescue</p>
              </div>
            </div>
            <nav className="flex items-center gap-2 text-sm">
              <Link
                href="/"
                className="rounded-lg border border-slate-700/80 bg-slate-900 px-3 py-1.5 font-medium text-slate-200 hover:border-emerald-500/50 hover:text-white"
              >
                Citizen Shield (EN / हि / ಕ)
              </Link>
              <Link
                href="/bank"
                className="rounded-lg bg-cyan-500/15 px-3 py-1.5 font-medium text-cyan-300 ring-1 ring-cyan-500/40 hover:bg-cyan-500/25"
              >
                Fraud Ops &amp; Bank Command
              </Link>
            </nav>
          </div>
        </header>
        {children}
      </body>
    </html>
  );
}
