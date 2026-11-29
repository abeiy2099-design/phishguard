import { ShieldHalf } from "lucide-react";

export function AuthCard({ title, description, children }: { title: string; description?: string; children?: React.ReactNode }) {
  return (
    <main className="grid min-h-dvh place-items-center px-4 py-10">
      <div className="w-full max-w-sm rounded-lg border border-border bg-card p-6">
        <div className="mb-5">
          <div className="mb-3 flex items-center gap-2 text-sm font-semibold">
            <ShieldHalf aria-hidden className="size-4 text-primary" />
            PhishGuard
          </div>
          <h1 className="text-lg font-semibold tracking-tight">{title}</h1>
          {description && <p className="mt-1 text-sm text-muted-foreground">{description}</p>}
        </div>
        {children}
      </div>
    </main>
  );
}
