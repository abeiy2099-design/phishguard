import type { Metadata } from "next";
import { ShieldHalf } from "lucide-react";

export const metadata: Metadata = { title: "Sign in" };

export default function LoginPage() {
  return (
    <main className="grid min-h-dvh place-items-center px-4">
      <div className="w-full max-w-sm rounded-lg border border-border bg-card p-6">
        <div className="mb-4 flex items-center gap-2">
          <ShieldHalf aria-hidden className="size-4 text-primary" />
          <h1 className="text-sm font-semibold">Sign in to PhishGuard</h1>
        </div>
        <p className="text-sm text-muted-foreground">Sign-in isn&apos;t enabled yet.</p>
      </div>
    </main>
  );
}
