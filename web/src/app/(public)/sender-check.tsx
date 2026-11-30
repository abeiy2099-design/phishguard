"use client";

import { useRef, useState } from "react";
import { AnimatePresence, motion, useReducedMotion } from "motion/react";
import { CircleCheck, Info, OctagonAlert, ShieldCheck, TriangleAlert } from "lucide-react";
import { FormError } from "@/components/field";
import { CheckList } from "@/components/result-view";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { api } from "@/lib/api";
import type { Check } from "@/lib/types";
import { cn } from "@/lib/utils";

interface SenderOut {
  id: string;
  address: string;
  domain: string;
  grade: "good" | "warn" | "bad";
  checks: Check[];
  notes: string[];
  remaining: number;
}

// icon + word, never color alone
const GRADE = {
  good: { label: "Healthy domain", icon: CircleCheck, cls: "text-verdict-safe border-verdict-safe/40 bg-verdict-safe/10" },
  warn: { label: "Needs attention", icon: TriangleAlert, cls: "text-verdict-suspicious border-verdict-suspicious/40 bg-verdict-suspicious/10" },
  bad: { label: "High risk", icon: OctagonAlert, cls: "text-verdict-phishing border-verdict-phishing/40 bg-verdict-phishing/10" },
} as const;

export function SenderCheck() {
  const [address, setAddress] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [out, setOut] = useState<SenderOut | null>(null);
  const resultRef = useRef<HTMLDivElement>(null);
  const reduce = useReducedMotion();

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    setBusy(true);
    try {
      const res = await api<SenderOut>("/check/sender", { json: { address } });
      setOut(res);
      requestAnimationFrame(() => resultRef.current?.scrollIntoView({ behavior: reduce ? "auto" : "smooth", block: "start" }));
    } catch (err) {
      setError(err instanceof Error ? err.message : "Something went wrong. Try again.");
    } finally {
      setBusy(false);
    }
  }

  const g = out ? GRADE[out.grade] : null;
  return (
    <div className="grid gap-6">
      <form onSubmit={submit} className="grid gap-3" aria-busy={busy}>
        <label htmlFor="sender" className="text-sm font-medium">
          Sender&apos;s email address or domain
        </label>
        <div className="flex flex-col gap-2 sm:flex-row">
          <Input
            id="sender"
            aria-describedby="sender-hint"
            value={address}
            onChange={(e) => setAddress(e.target.value)}
            inputMode="email"
            autoComplete="off"
            spellCheck={false}
            maxLength={320}
            placeholder="billing@example.com"
            className="h-11 font-mono text-sm sm:max-w-md"
          />
          <Button type="submit" size="lg" className="h-11 px-5" disabled={busy || address.trim().length < 3}>
            {busy ? "Checking…" : "Check sender"}
          </Button>
        </div>
        <p id="sender-hint" className="flex items-start gap-1.5 text-xs text-muted-foreground">
          <ShieldCheck aria-hidden className="mt-px size-3.5 shrink-0 text-verdict-safe" />
          Looks up the domain&apos;s mail servers, SPF, DMARC, DKIM, age and blocklist status. We never email the address, and nothing is stored.
        </p>
        <FormError message={error} />
      </form>

      <AnimatePresence>
        {out && g && (
          <motion.div
            key={out.id}
            ref={resultRef}
            initial={reduce ? false : { opacity: 0, y: 12 }}
            animate={{ opacity: 1, y: 0 }}
            transition={{ duration: 0.25, ease: "easeOut" }}
            className="grid scroll-mt-4 gap-4 rounded-lg border border-border bg-card/40 p-4 md:p-5"
            aria-live="polite"
          >
            <div className="flex flex-wrap items-center gap-3">
              <span className={cn("inline-flex items-center gap-1.5 rounded-md border px-3 py-1.5 text-base font-medium [&_svg]:size-5", g.cls)}>
                <g.icon aria-hidden /> {g.label}
              </span>
              <span className="min-w-0 font-mono text-xs break-all text-muted-foreground">{out.address || out.domain}</span>
              <span className="text-xs text-muted-foreground sm:ml-auto">
                {out.remaining} sender {out.remaining === 1 ? "check" : "checks"} left today
              </span>
            </div>
            <CheckList checks={out.checks} />
            {out.notes.map((n) => (
              <p key={n} className="flex items-start gap-2 text-xs text-muted-foreground">
                <Info aria-hidden className="mt-px size-3.5 shrink-0" /> {n}
              </p>
            ))}
            <p className="text-xs text-muted-foreground">
              A healthy domain can still send phishing if an account on it is hacked. For a full verdict, paste the whole email in the other tab.
            </p>
          </motion.div>
        )}
      </AnimatePresence>
    </div>
  );
}
