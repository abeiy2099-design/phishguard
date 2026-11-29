import type { Metadata } from "next";
import { Suspense } from "react";
import { PageHeader } from "@/components/page-header";
import { SettingsPanel } from "./settings-panel";

export const metadata: Metadata = { title: "Settings" };

export default function SettingsPage() {
  return (
    <>
      <PageHeader title="Settings" description="Your account, two-factor sign-in, Gmail and your data." />
      <Suspense>
        <SettingsPanel />
      </Suspense>
    </>
  );
}
