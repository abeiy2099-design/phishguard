"use client";

import Link from "next/link";
import { Inbox, Mail, Paperclip, Upload } from "lucide-react";
import { buttonVariants } from "@/components/ui/button";
import { VerdictBadge } from "@/components/verdict-badge";
import { api } from "@/lib/api";
import { formatDate } from "@/lib/format";
import type { AnalysisSummary } from "@/lib/types";
import { usePoll } from "@/lib/use-poll";

const SOURCE = { paste: { label: "Pasted", icon: Paperclip }, upload: { label: "Uploaded", icon: Upload }, gmail: { label: "Gmail", icon: Mail } };

const pending = (rows: AnalysisSummary[]) => rows.some((a) => a.status === "queued" || a.status === "running");

/** `source`/`base` let the public demo reuse this list with its read-only samples. */
export function AnalysesList({ source = "/analyses?limit=100", base = "/analyses" }: { source?: string; base?: string }) {
  const { data, error } = usePoll(() => api<AnalysisSummary[]>(source), pending);

  if (error) return <p role="alert" className="text-sm text-destructive">{error}</p>;
  if (!data) return <p className="text-sm text-muted-foreground">Loading…</p>;

  if (data.length === 0) {
    return (
      <section className="flex flex-col items-start gap-3 rounded-lg border border-dashed border-border p-6">
        <Inbox aria-hidden className="size-5 text-muted-foreground" />
        <div>
          <h2 className="text-sm font-medium">No analyses yet</h2>
          <p className="mt-1 text-sm text-muted-foreground">Submit a suspicious email to get your first verdict.</p>
        </div>
        <Link href="/analyses/new" className={buttonVariants({ size: "lg", className: "h-11 px-4" })}>
          New analysis
        </Link>
      </section>
    );
  }

  return (
    <>
      {/* phones: cards */}
      <ul className="grid gap-2 md:hidden">
        {data.map((a) => (
          <li key={a.id}>
            <Link href={`${base}/${a.id}`} className="block rounded-lg border border-border bg-card p-3 hover:bg-accent focus-visible:ring-2 focus-visible:ring-ring focus-visible:outline-none">
              <div className="flex items-start justify-between gap-2">
                <p className="line-clamp-2 text-sm font-medium break-words">{a.subject || "(no subject)"}</p>
                <VerdictBadge verdict={a.verdict} status={a.status} />
              </div>
              <p className="mt-1 truncate font-mono text-xs text-muted-foreground">{a.from_addr || "unknown sender"}</p>
              <p className="mt-1 text-xs text-muted-foreground">{formatDate(a.created_at)}</p>
            </Link>
          </li>
        ))}
      </ul>

      {/* tablet and up: table */}
      <div className="hidden overflow-x-auto rounded-lg border border-border md:block">
        <table className="w-full text-sm">
          <caption className="sr-only">Your analyses, newest first</caption>
          <thead className="bg-muted text-left text-xs text-muted-foreground">
            <tr>
              <th scope="col" className="px-3 py-2 font-medium">Verdict</th>
              <th scope="col" className="px-3 py-2 font-medium">Subject</th>
              <th scope="col" className="px-3 py-2 font-medium">From</th>
              <th scope="col" className="px-3 py-2 text-right font-medium">Rule score</th>
              <th scope="col" className="px-3 py-2 font-medium">Source</th>
              <th scope="col" className="px-3 py-2 font-medium">Submitted</th>
            </tr>
          </thead>
          <tbody>
            {data.map((a) => {
              const S = SOURCE[a.source];
              return (
                <tr key={a.id} className="border-t border-border hover:bg-accent/60">
                  <td className="px-3 py-2"><VerdictBadge verdict={a.verdict} status={a.status} /></td>
                  <td className="max-w-80 px-3 py-2">
                    <Link href={`${base}/${a.id}`} className="line-clamp-1 font-medium underline-offset-4 hover:underline focus-visible:underline focus-visible:outline-none">
                      {a.subject || "(no subject)"}
                    </Link>
                  </td>
                  <td className="max-w-64 truncate px-3 py-2 font-mono text-xs text-muted-foreground">{a.from_addr}</td>
                  <td className="px-3 py-2 text-right font-mono tabular-nums">{a.score ?? "–"}</td>
                  <td className="px-3 py-2 text-xs text-muted-foreground">
                    <span className="inline-flex items-center gap-1.5"><S.icon aria-hidden className="size-3.5" />{S.label}</span>
                  </td>
                  <td className="px-3 py-2 text-xs whitespace-nowrap text-muted-foreground">{formatDate(a.created_at)}</td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
    </>
  );
}
