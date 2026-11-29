import type { Metadata } from "next";
import { notFound } from "next/navigation";
import { cookies, privacy, refunds, terms } from "@/content/legal";
import { Markdown } from "@/lib/markdown";

const PAGES = {
  privacy: { title: "Privacy Policy", source: privacy },
  terms: { title: "Terms of Service", source: terms },
  refunds: { title: "Refund Policy", source: refunds },
  cookies: { title: "Cookie Policy", source: cookies },
} as const;

type Slug = keyof typeof PAGES;

export const dynamicParams = false;

export function generateStaticParams() {
  return Object.keys(PAGES).map((page) => ({ page }));
}

export async function generateMetadata({ params }: { params: Promise<{ page: string }> }): Promise<Metadata> {
  const { page } = await params;
  return { title: PAGES[page as Slug]?.title ?? "Legal" };
}

export default async function LegalPage({ params }: { params: Promise<{ page: string }> }) {
  const { page } = await params;
  const entry = PAGES[page as Slug];
  if (!entry) notFound();
  return (
    <article className="max-w-prose text-sm leading-relaxed text-muted-foreground [&_h1]:text-foreground [&_h2]:text-foreground">
      <Markdown source={entry.source} />
    </article>
  );
}
