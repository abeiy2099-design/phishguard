import type { Metadata } from "next";
import { AnalysesList } from "@/app/(console)/analyses/analyses-list";
import { DemoBanner } from "./demo-banner";

export const metadata: Metadata = {
  title: "Demo",
  description: "Seven sample emails analyzed by PhishGuard: lookalike domains, fake invoices, hidden instructions aimed at AI tools.",
};

export default function DemoPage() {
  return (
    <div className="grid gap-5">
      <DemoBanner />
      <div>
        <h1 className="text-xl font-semibold tracking-tight">Sample analyses</h1>
        <p className="mt-1 max-w-prose text-sm text-muted-foreground">
          This is the analyst console with seven sample emails, all made up for testing. Open one to see the signals, the
          AI verdict and the recommended action.
        </p>
      </div>
      <AnalysesList source="/demo/analyses" base="/demo" />
    </div>
  );
}
