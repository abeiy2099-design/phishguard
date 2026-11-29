"use client";

import Link from "next/link";
import { useParams, useRouter } from "next/navigation";
import { ArrowLeft } from "lucide-react";
import { ConfirmButton } from "@/components/confirm-button";
import { ResultView } from "@/components/result-view";
import { VerdictBadge } from "@/components/verdict-badge";
import { api } from "@/lib/api";
import { formatDate } from "@/lib/format";
import type { AnalysisDetail as Detail } from "@/lib/types";
import { usePoll } from "@/lib/use-poll";

/** The demo passes its own page/API paths and `readOnly`, which hides the delete action. */
export function AnalysisDetail({ base = "/analyses", apiBase = "/analyses", readOnly = false }: { base?: string; apiBase?: string; readOnly?: boolean }) {
  const { id } = useParams<{ id: string }>();
  const router = useRouter();
  const { data: a, error } = usePoll(
    () => api<Detail>(`${apiBase}/${id}`),
    (d) => d.status === "queued" || d.status === "running",
  );

  if (error) {
    return (
      <div className="grid gap-3">
        <p role="alert" className="text-sm text-destructive">{error}</p>
        <Link href={base} className="text-sm text-primary underline-offset-4 hover:underline">Back to analyses</Link>
      </div>
    );
  }
  if (!a) return <p className="text-sm text-muted-foreground">Loading…</p>;

  const r = a.result;

  return (
    <article className="max-w-5xl">
      <Link href={base} className="mb-4 inline-flex min-h-11 items-center gap-1.5 text-sm text-muted-foreground hover:text-foreground">
        <ArrowLeft aria-hidden className="size-4" /> All analyses
      </Link>

      <header className="grid gap-3 pb-5">
        <div className="flex flex-wrap items-center gap-3">
          <VerdictBadge verdict={a.verdict} status={a.status} size="lg" />
          {r && <span className="font-mono text-xs text-muted-foreground">Rule score {r.score}/100 ({r.level} risk)</span>}
        </div>
        <h1 className="text-lg font-semibold tracking-tight break-words">{a.subject || "(no subject)"}</h1>
        <p className="font-mono text-xs break-all text-muted-foreground">
          {r?.summary.from_name && <>{r.summary.from_name} </>}&lt;{a.from_addr}&gt; · {readOnly ? "sample" : <>submitted {formatDate(a.created_at)}</>}
          {a.filename && <> · {a.filename}</>}
        </p>
      </header>

      {a.status === "failed" && <p role="alert" className="text-sm text-destructive">{a.error}</p>}
      {(a.status === "queued" || a.status === "running") && (
        <p role="status" className="text-sm text-muted-foreground">Analyzing. This page updates by itself.</p>
      )}

      {r && <ResultView result={r} />}

      {!readOnly && (
      <section className="border-t border-border py-5">
        <ConfirmButton
          label="Delete this analysis"
          question="Delete it and the stored email for good?"
          confirmLabel="Delete permanently"
          onConfirm={async () => {
            await api(`/analyses/${a.id}`, { method: "DELETE" });
            router.push("/analyses");
          }}
        />
      </section>
      )}
    </article>
  );
}
