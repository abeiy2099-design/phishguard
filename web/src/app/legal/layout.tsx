import Link from "next/link";
import { ShieldHalf } from "lucide-react";
import { SiteFooter } from "@/components/site-footer";

export default function LegalLayout({ children }: { children: React.ReactNode }) {
  return (
    <div className="mx-auto flex min-h-dvh max-w-3xl flex-col px-4 md:px-8">
      <header className="flex h-14 items-center">
        <Link href="/analyses" className="inline-flex min-h-11 items-center gap-2 text-sm font-semibold">
          <ShieldHalf aria-hidden className="size-4 text-primary" /> PhishGuard
        </Link>
      </header>
      <main className="flex-1 py-6">{children}</main>
      <SiteFooter className="mt-10" />
    </div>
  );
}
