import type { Metadata } from "next";
import Link from "next/link";
import { FilePlus2 } from "lucide-react";
import { PageHeader } from "@/components/page-header";
import { buttonVariants } from "@/components/ui/button";
import { AnalysesList } from "./analyses-list";

export const metadata: Metadata = { title: "Analyses" };

export default function AnalysesPage() {
  return (
    <>
      <PageHeader
        title="Analyses"
        description="Every email you submit, with its verdict. Analyses are deleted automatically after 90 days."
        action={
          <Link href="/analyses/new" className={buttonVariants({ size: "lg", className: "h-11 px-4" })}>
            <FilePlus2 aria-hidden /> New analysis
          </Link>
        }
      />
      <AnalysesList />
    </>
  );
}
