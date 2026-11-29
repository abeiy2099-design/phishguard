"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";
import { FilePlus2, Inbox, Settings, ShieldHalf } from "lucide-react";
import { ApiStatus } from "@/components/api-status";
import { cn } from "@/lib/utils";

const NAV = [
  { href: "/analyses", label: "Analyses", icon: Inbox, exact: true },
  { href: "/analyses/new", label: "New analysis", icon: FilePlus2, exact: true },
  { href: "/settings", label: "Settings", icon: Settings, exact: false },
];

export function AppShell({ children }: { children: React.ReactNode }) {
  const pathname = usePathname();

  return (
    <div className="min-h-dvh md:grid md:grid-cols-[13.5rem_1fr]">
      <aside className="border-b border-sidebar-border bg-sidebar md:sticky md:top-0 md:flex md:h-dvh md:flex-col md:border-r md:border-b-0">
        <div className="flex h-12 items-center gap-2 px-4">
          <ShieldHalf aria-hidden className="size-4 text-primary" />
          <span className="text-sm font-semibold tracking-tight">PhishGuard</span>
        </div>
        <nav aria-label="Main" className="flex gap-1 overflow-x-auto px-2 pb-2 md:flex-col md:overflow-visible md:pb-0">
          {NAV.map(({ href, label, icon: Icon, exact }) => {
            const active = exact ? pathname === href : pathname.startsWith(href);
            return (
              <Link
                key={href}
                href={href}
                aria-current={active ? "page" : undefined}
                className={cn(
                  "flex h-11 shrink-0 items-center gap-2.5 rounded-md px-3 text-sm text-muted-foreground transition-colors duration-200",
                  "hover:bg-sidebar-accent hover:text-sidebar-accent-foreground focus-visible:ring-2 focus-visible:ring-ring focus-visible:outline-none",
                  active && "bg-sidebar-accent text-sidebar-accent-foreground",
                )}
              >
                <Icon aria-hidden className="size-4" />
                {label}
              </Link>
            );
          })}
        </nav>
        <div className="hidden border-t border-sidebar-border px-4 py-3 md:mt-auto md:block">
          <ApiStatus />
        </div>
      </aside>
      <main className="min-w-0 px-4 py-6 md:px-8">{children}</main>
    </div>
  );
}
