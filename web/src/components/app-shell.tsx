"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";
import { FilePlus2, Inbox, LogOut, Settings, ShieldHalf } from "lucide-react";
import { ApiStatus } from "@/components/api-status";
import { SiteFooter } from "@/components/site-footer";
import { useSession } from "@/components/session";
import { cn } from "@/lib/utils";

const NAV = [
  { href: "/analyses", label: "Analyses", icon: Inbox, exact: true },
  { href: "/analyses/new", label: "New analysis", icon: FilePlus2, exact: true },
  { href: "/settings", label: "Settings", icon: Settings, exact: false },
];

export function AppShell({ children }: { children: React.ReactNode }) {
  const pathname = usePathname();
  const { user, signOut } = useSession();

  return (
    <div className="min-h-dvh md:grid md:grid-cols-[13.5rem_1fr]">
      <aside className="border-b border-sidebar-border bg-sidebar md:sticky md:top-0 md:flex md:h-dvh md:flex-col md:border-r md:border-b-0">
        <div className="flex h-12 items-center gap-2 px-4">
          <ShieldHalf aria-hidden className="size-4 text-primary" />
          <span className="text-sm font-semibold tracking-tight">PhishGuard</span>
          <button
            type="button"
            onClick={signOut}
            aria-label="Sign out"
            className="-mr-2 ml-auto grid size-11 place-items-center rounded-md text-muted-foreground hover:bg-sidebar-accent hover:text-foreground focus-visible:ring-2 focus-visible:ring-ring focus-visible:outline-none md:hidden"
          >
            <LogOut aria-hidden className="size-4" />
          </button>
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
        <div className="hidden gap-2 border-t border-sidebar-border px-4 py-3 md:mt-auto md:grid">
          <ApiStatus />
          {user && <p className="truncate text-xs text-muted-foreground" title={user.email}>{user.email}</p>}
          <button
            type="button"
            onClick={signOut}
            className="-mx-2 flex h-11 items-center gap-2 rounded-md px-2 text-sm text-muted-foreground hover:bg-sidebar-accent hover:text-foreground focus-visible:ring-2 focus-visible:ring-ring focus-visible:outline-none"
          >
            <LogOut aria-hidden className="size-4" />
            Sign out
          </button>
        </div>
      </aside>
      <div className="flex min-w-0 flex-col px-4 md:min-h-dvh md:px-8">
        <main className="flex-1 py-6">{children}</main>
        <SiteFooter className="mt-10" />
      </div>
    </div>
  );
}
