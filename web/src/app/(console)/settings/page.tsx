import type { Metadata } from "next";
import { PageHeader } from "@/components/page-header";

export const metadata: Metadata = { title: "Settings" };

export default function SettingsPage() {
  return (
    <>
      <PageHeader title="Settings" description="Account, two-factor sign-in and data export." />
      <p className="text-sm text-muted-foreground">Account settings arrive with sign-in.</p>
    </>
  );
}
