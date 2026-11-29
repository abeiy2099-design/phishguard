import Link from "next/link";
import { ShieldHalf } from "lucide-react";

const NAV = [
  { href: "/demo", label: "Demo" },
  { href: "/about", label: "About" },
];

export function PublicHeader() {
  return (
    <header className="flex h-14 items-center gap-1">
      <Link href="/" className="mr-auto inline-flex min-h-11 items-center gap-2 text-sm font-semibold tracking-tight">
        <ShieldHalf aria-hidden className="size-4 text-primary" /> PhishGuard
      </Link>
      <nav aria-label="Site" className="flex items-center gap-1 text-sm">
        {NAV.map((n) => (
          <Link key={n.href} href={n.href} className="inline-flex min-h-11 items-center rounded-md px-3 text-muted-foreground hover:bg-accent hover:text-foreground">
            {n.label}
          </Link>
        ))}
        <Link href="/analyses" className="inline-flex min-h-11 items-center rounded-md border border-border px-3 hover:bg-accent">
          Sign in
        </Link>
      </nav>
    </header>
  );
}
