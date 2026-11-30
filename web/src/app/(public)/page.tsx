import type { Metadata } from "next";
import Image from "next/image";
import Link from "next/link";
import { Bot, ListChecks, ScanSearch } from "lucide-react";
import { buttonVariants } from "@/components/ui/button";
import { CheckTabs } from "./check-tabs";
import { Reveal } from "./reveal";

export const metadata: Metadata = {
  title: { absolute: "PhishGuard: free phishing email check" },
  description:
    "Paste a suspicious email and see whether it's phishing. PhishGuard checks the sender, links and attachments, asks Claude for a second opinion and tells you what to do next.",
};

const STEPS = [
  {
    icon: ScanSearch,
    title: "Rule checks",
    text: "Sender authentication, lookalike domains, links that hide where they go, pressure tactics and risky attachments. Each finding adds points to a 0-100 score.",
  },
  {
    icon: Bot,
    title: "AI second opinion",
    text: "Claude reads the message as untrusted evidence and weighs the findings. Every reason it gives has to point to a real signal.",
  },
  {
    icon: ListChecks,
    title: "A clear next step",
    text: "Phishing, suspicious or looks safe, with the evidence behind it and one thing to do now: delete and block, report it, or verify with the sender.",
  },
];

export default function Home() {
  return (
    <div className="grid gap-16 md:gap-20">
      <section className="grid gap-6 pt-4 md:pt-10">
        <Reveal className="grid gap-3">
          <p className="font-mono text-xs text-primary">Free phishing email check</p>
          <h1 className="max-w-2xl text-3xl font-semibold tracking-tight text-balance md:text-4xl">Is this email trying to phish you?</h1>
          <p className="max-w-2xl text-base text-muted-foreground">
            Paste the raw source of a suspicious email. PhishGuard checks the sender, the links and the attachments, asks
            Claude for a second opinion, and tells you what to do next. Only have the sender&apos;s address? Check how
            trustworthy its domain looks instead.
          </p>
        </Reveal>
        <CheckTabs />
        <details className="max-w-2xl text-sm text-muted-foreground">
          <summary className="min-h-11 cursor-pointer content-center hover:text-foreground">How do I get the raw source of an email?</summary>
          <ul className="mt-1 grid list-disc gap-1 pl-5">
            <li>Gmail: open the email, click ⋮ (More), then Show original, then Copy to clipboard.</li>
            <li>Outlook on the web: open the email, click ⋯, then View, then View message source.</li>
            <li>Apple Mail: View, then Message, then Raw Source.</li>
          </ul>
        </details>
      </section>

      <section aria-labelledby="how" className="grid gap-6">
        <h2 id="how" className="text-xl font-semibold tracking-tight">How it works</h2>
        <ol className="grid gap-3 md:grid-cols-3">
          {STEPS.map((s, i) => (
            <li key={s.title} className="grid content-start gap-2 rounded-lg border border-border bg-card p-4">
              <span className="flex items-center gap-2 text-sm font-semibold">
                <span className="grid size-7 place-items-center rounded-md bg-primary/15 font-mono text-xs text-primary">{i + 1}</span>
                <s.icon aria-hidden className="size-4 text-muted-foreground" />
                {s.title}
              </span>
              <p className="text-sm text-muted-foreground">{s.text}</p>
            </li>
          ))}
        </ol>
      </section>

      <section aria-labelledby="console" className="grid items-center gap-6 md:grid-cols-[1fr_1.4fr]">
        <div className="grid gap-3">
          <h2 id="console" className="text-xl font-semibold tracking-tight">Built for security analysts</h2>
          <p className="text-sm text-muted-foreground">
            The full console keeps a history of every analysis, can import straight from Gmail, and shows the evidence an analyst
            needs: authentication results, the received chain, every link defanged, every attachment hashed. Hidden
            instructions aimed at AI tools are flagged, not obeyed.
          </p>
          <div className="flex flex-wrap gap-2 pt-1">
            <Link href="/demo" className={buttonVariants({ size: "lg", className: "h-11 px-4" })}>
              Explore the demo
            </Link>
            <Link href="/about" className={buttonVariants({ variant: "outline", size: "lg", className: "h-11 px-4" })}>
              About the project
            </Link>
          </div>
        </div>
        <Link href="/demo" className="block overflow-hidden rounded-lg border border-border">
          <Image
            src="/screenshots/analyses.png"
            alt="The PhishGuard console listing analyzed emails with phishing, suspicious and safe verdicts"
            width={1280}
            height={900}
            unoptimized
            className="h-auto w-full"
          />
        </Link>
      </section>
    </div>
  );
}
