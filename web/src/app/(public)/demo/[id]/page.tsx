import type { Metadata } from "next";
import { AnalysisDetail } from "@/app/(console)/analyses/[id]/analysis-detail";
import { DemoBanner } from "../demo-banner";

export const metadata: Metadata = { title: "Demo analysis" };

export default function DemoAnalysisPage() {
  return (
    <div className="grid gap-5">
      <DemoBanner />
      <AnalysisDetail base="/demo" apiBase="/demo/analyses" readOnly />
    </div>
  );
}
