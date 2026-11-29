import { PublicHeader } from "@/components/public-header";
import { SiteFooter } from "@/components/site-footer";

export default function PublicLayout({ children }: { children: React.ReactNode }) {
  return (
    <div className="mx-auto flex min-h-dvh max-w-5xl flex-col px-4 md:px-8">
      <PublicHeader />
      <main className="flex-1 py-6">{children}</main>
      <SiteFooter className="mt-10" />
    </div>
  );
}
