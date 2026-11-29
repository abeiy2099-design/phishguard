import Link from "next/link";
import { CREATOR } from "@/lib/creator";
import { OPERATOR } from "@/lib/operator";
import { cn } from "@/lib/utils";

const LINKS = [
  { href: "/legal/privacy", label: "Privacy" },
  { href: "/legal/terms", label: "Terms" },
  { href: "/legal/refunds", label: "Refunds" },
  { href: "/legal/cookies", label: "Cookies" },
];

export function SiteFooter({ className }: { className?: string }) {
  return (
    <footer className={cn("border-t border-border pt-4 pb-6 text-xs text-muted-foreground", className)}>
      <nav aria-label="Legal" className="flex flex-wrap gap-x-1">
        {LINKS.map((l) => (
          <Link key={l.href} href={l.href} className="inline-flex min-h-11 items-center px-2 first:pl-0 hover:text-foreground hover:underline underline-offset-4">
            {l.label}
          </Link>
        ))}
      </nav>
      <p>
        Built by{" "}
        <Link href="/about" className="underline-offset-4 hover:text-foreground hover:underline">
          {CREATOR.name}
        </Link>
        , {CREATOR.title}
      </p>
      <p className="mt-1">
        {OPERATOR.name} · {OPERATOR.location}
      </p>
    </footer>
  );
}
