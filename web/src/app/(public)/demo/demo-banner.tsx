import Link from "next/link";
import { Eye } from "lucide-react";

export function DemoBanner() {
  return (
    <p className="flex flex-wrap items-center gap-x-2 gap-y-1 rounded-md border border-primary/40 bg-primary/10 px-3 py-2 text-sm">
      <Eye aria-hidden className="size-4 shrink-0 text-primary" />
      You&apos;re viewing a read-only demo.
      <Link href="/" className="font-medium text-primary underline-offset-4 hover:underline">
        Check your own email
      </Link>
    </p>
  );
}
