import type { Metadata } from "next";
import { ExternalLink } from "lucide-react";
import { CREATOR } from "@/lib/creator";
import { OPERATOR } from "@/lib/operator";

export const metadata: Metadata = {
  title: "About",
  description: `Why ${CREATOR.name} built PhishGuard, and how it keeps hostile email contained.`,
};

const DOCS = `${CREATOR.repo}/blob/main/docs`;

function Out({ href, children }: { href: string; children: React.ReactNode }) {
  return (
    <a href={href} target="_blank" rel="noopener noreferrer" className="inline-flex min-h-11 items-center gap-1.5 font-medium text-primary underline-offset-4 hover:underline">
      {children} <ExternalLink aria-hidden className="size-3.5" />
    </a>
  );
}

export default function AboutPage() {
  return (
    <article className="grid max-w-prose gap-8 text-sm leading-relaxed">
      <header>
        <p className="font-mono text-xs text-primary">About</p>
        <h1 className="mt-1 text-2xl font-semibold tracking-tight">{CREATOR.name}</h1>
        <p className="text-muted-foreground">{CREATOR.title} · Katy, Texas</p>
      </header>

      <section className="grid gap-3">
        <p>
          I work in security operations: threat detection and incident response, day to day in tools like Splunk, QRadar,
          CrowdStrike, SentinelOne and Proofpoint. I hold an M.S. in Cybersecurity and the CompTIA Security+ certification,
          and I&apos;m CJIS certified.
        </p>
        <p>
          Reported phishing lands in the security queue every day, and every report needs the same first look: who really
          sent it, where the links go, what the attachments are, and whether anyone should act on it. I built PhishGuard to do
          that first look in seconds and to show its reasoning, so the analyst can make the call faster and with the evidence
          in front of them.
        </p>
      </section>

      <section className="grid gap-3">
        <h2 className="text-base font-semibold">How it works</h2>
        <ul className="grid list-disc gap-2 pl-5">
          <li>Rule checks on sender authentication (SPF, DKIM, DMARC), lookalike domains, links, wording and attachments add up to a 0-100 score.</li>
          <li>Live lookups add domain age (RDAP) and mail records (DNS).</li>
          <li>Claude gives a second opinion. Every reason it gives must point to a real signal, and if the rules say high risk, a &quot;safe&quot; answer is held at &quot;suspicious&quot;.</li>
          <li>The email is treated as hostile input throughout: it&apos;s fenced off from the model as untrusted text, text aimed at AI tools is flagged as phishing, links are shown defanged and never fetched, and attachments are hashed, never opened.</li>
        </ul>
      </section>

      <section className="grid gap-3">
        <h2 className="text-base font-semibold">How it&apos;s built</h2>
        <p>
          FastAPI, Postgres, Redis and a background worker behind a Next.js console, all in Docker. Invite-only accounts with
          argon2id passwords, two-factor sign-in, CSRF protection and rate limits. A per-request nonce Content Security
          Policy, and app containers that run read-only, as non-root, with no Linux capabilities. Over 140 automated tests.
        </p>
        <div className="flex flex-wrap gap-x-5">
          <Out href={`${DOCS}/THREAT_MODEL.md`}>Threat model</Out>
          <Out href={`${DOCS}/ARCHITECTURE.md`}>Architecture</Out>
          <Out href={CREATOR.repo}>Source code</Out>
        </div>
      </section>

      <section className="grid gap-3">
        <h2 className="text-base font-semibold">Get in touch</h2>
        <div className="flex flex-wrap gap-x-5">
          <Out href={CREATOR.linkedin}>LinkedIn</Out>
          <Out href={CREATOR.github}>GitHub</Out>
        </div>
        <p className="text-xs text-muted-foreground">This PhishGuard server is operated by {OPERATOR.name}.</p>
      </section>
    </article>
  );
}
