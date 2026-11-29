import type { Metadata } from "next";
import Link from "next/link";
import { Inbox } from "lucide-react";
import { PageHeader } from "@/components/page-header";
import { buttonVariants } from "@/components/ui/button";

export const metadata: Metadata = { title: "Analyses" };

export default function AnalysesPage() {
  return (
    <>
      <PageHeader title="Analyses" description="Every email you submit shows up here with its verdict and the signals behind it." />
      <section className="flex flex-col items-start gap-3 rounded-lg border border-dashed border-border p-6">
        <Inbox aria-hidden className="size-5 text-muted-foreground" />
        <div>
          <h2 className="text-sm font-medium">No analyses yet</h2>
          <p className="mt-1 text-sm text-muted-foreground">Submit a suspicious email to get your first verdict.</p>
        </div>
        <Link href="/analyses/new" className={buttonVariants({ size: "lg", className: "h-11 px-4" })}>
          New analysis
        </Link>
      </section>
    </>
  );
}
