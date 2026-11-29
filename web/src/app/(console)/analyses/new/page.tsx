import type { Metadata } from "next";
import { PageHeader } from "@/components/page-header";
import { NewAnalysis } from "./new-analysis";

export const metadata: Metadata = { title: "New analysis" };

export default function NewAnalysisPage() {
  return (
    <>
      <PageHeader
        title="New analysis"
        description="Give PhishGuard the raw source of a suspicious email. Nothing in it is opened, rendered or run, and its links are never visited."
      />
      <NewAnalysis />
    </>
  );
}
