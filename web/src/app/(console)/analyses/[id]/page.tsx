import type { Metadata } from "next";
import { AnalysisDetail } from "./analysis-detail";

export const metadata: Metadata = { title: "Analysis" };

export default function AnalysisPage() {
  return <AnalysisDetail />;
}
