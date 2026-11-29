"use client";

import { useRef, useState } from "react";
import { AnimatePresence, motion, useReducedMotion } from "motion/react";
import { ShieldCheck } from "lucide-react";
import { FormError } from "@/components/field";
import { ResultView } from "@/components/result-view";
import { Button } from "@/components/ui/button";
import { VerdictBadge } from "@/components/verdict-badge";
import { api } from "@/lib/api";
import type { AnalysisResult, Verdict } from "@/lib/types";

const MAX_BYTES = 1024 * 1024;

// a made-up lookalike-domain email (also api/fixtures/phish_paypal_lookalike.eml)
const SAMPLE = `Return-Path: <bounce@paypa1-secure.com>
Authentication-Results: mx.recipient.example; spf=softfail smtp.mailfrom=paypa1-secure.com; dkim=none; dmarc=fail header.from=paypa1-secure.com
Received: from vps-17.hosting.example ([192.0.2.88]) by mx.recipient.example; Wed, 25 Nov 2026 03:41:00 +0000
From: "PayPal Service" <service@paypa1-secure.com>
Reply-To: support@paypa1-secure.com
To: reader@recipient.example
Subject: Action required: your account will be suspended
Date: Wed, 25 Nov 2026 03:41:00 +0000
Message-ID: <a81c@paypa1-secure.com>
MIME-Version: 1.0
Content-Type: text/html; charset=utf-8

<html><body>
<p>Dear customer,</p>
<p>We noticed unusual activity on your account. To avoid suspension you must verify your account within 24 hours.</p>
<p><a href="http://paypa1-secure.com/signin?id=8812">https://www.paypal.com/signin</a></p>
<p>If you do not confirm your password and billing information, your account will be suspended.</p>
<p>PayPal Security Team</p>
</body></html>
`;

const PUBLIC_AI_NOTES = {
  "skipped:daily_limit": "Today's free AI checks are used up, so the rule checks decided this one. AI verdicts are back tomorrow.",
  "skipped:no_api_key": "AI verdicts are off on the free check right now. The rule checks decided.",
};

interface CheckOut {
  id: string;
  verdict: Verdict;
  result: AnalysisResult;
  remaining: number;
}

export function FreeCheck() {
  const [raw, setRaw] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [out, setOut] = useState<CheckOut | null>(null);
  const resultRef = useRef<HTMLDivElement>(null);
  const reduce = useReducedMotion();

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    if (new Blob([raw]).size > MAX_BYTES) return setError("The free check takes emails up to 1 MB.");
    setBusy(true);
    try {
      const res = await api<CheckOut>("/check", { json: { raw } });
      setOut(res);
      requestAnimationFrame(() => resultRef.current?.scrollIntoView({ behavior: reduce ? "auto" : "smooth", block: "start" }));
    } catch (err) {
      setError(err instanceof Error ? err.message : "Something went wrong. Try again.");
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="grid gap-6">
      <form onSubmit={submit} className="grid gap-3" aria-busy={busy}>
        <label htmlFor="raw" className="sr-only">
          Raw email source
        </label>
        <textarea
          id="raw"
          aria-describedby="raw-hint"
          value={raw}
          onChange={(e) => setRaw(e.target.value)}
          spellCheck={false}
          rows={9}
          className="min-h-48 w-full rounded-lg border border-input bg-card p-3 font-mono text-xs leading-relaxed outline-none focus-visible:border-ring focus-visible:ring-3 focus-visible:ring-ring/50"
          placeholder={"Paste the full email source here, headers included:\n\nReceived: from ...\nFrom: ...\nSubject: ...\n\n..."}
        />
        <div className="flex flex-wrap items-center gap-2">
          <Button type="submit" size="lg" className="h-11 px-5" disabled={busy || !raw.trim()}>
            {busy ? "Checking…" : "Check this email"}
          </Button>
          <Button type="button" variant="outline" size="lg" className="h-11 px-4" disabled={busy} onClick={() => setRaw(SAMPLE)}>
            Use a sample
          </Button>
          {busy && <span role="status" className="text-xs text-muted-foreground">Running checks. This can take up to 30 seconds.</span>}
        </div>
        <p id="raw-hint" className="flex items-start gap-1.5 text-xs text-muted-foreground">
          <ShieldCheck aria-hidden className="mt-px size-3.5 shrink-0 text-verdict-safe" />
          Nothing you paste is stored. Five free checks a day.
        </p>
        <FormError message={error} />
      </form>

      <AnimatePresence>
        {out && (
          <motion.div
            key={out.id}
            ref={resultRef}
            initial={reduce ? false : { opacity: 0, y: 12 }}
            animate={{ opacity: 1, y: 0 }}
            transition={{ duration: 0.25, ease: "easeOut" }}
            className="scroll-mt-4 rounded-lg border border-border bg-card/40 p-4 md:p-5"
            aria-live="polite"
          >
            <div className="flex flex-wrap items-center gap-3 pb-4">
              <VerdictBadge verdict={out.verdict} status="done" size="lg" />
              <span className="font-mono text-xs text-muted-foreground">
                Rule score {out.result.score}/100 ({out.result.level} risk)
              </span>
              <span className="text-xs text-muted-foreground sm:ml-auto">
                {out.remaining} free {out.remaining === 1 ? "check" : "checks"} left today
              </span>
            </div>
            <p className="pb-2 text-sm font-medium break-words">{out.result.summary.subject || "(no subject)"}</p>
            <ResultView result={out.result} aiNotes={PUBLIC_AI_NOTES} />
          </motion.div>
        )}
      </AnimatePresence>
    </div>
  );
}
