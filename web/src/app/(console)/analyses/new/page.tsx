import type { Metadata } from "next";
import { PageHeader } from "@/components/page-header";

export const metadata: Metadata = { title: "New analysis" };

export default function NewAnalysisPage() {
  return (
    <>
      <PageHeader
        title="New analysis"
        description="Paste the raw source of an email or upload an .eml file. Nothing in the email is opened, rendered or run."
      />
      <p className="text-sm text-muted-foreground">Email submission is being built and isn&apos;t available yet.</p>
    </>
  );
}
