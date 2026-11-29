"use client";

import { useEffect, useRef, useState } from "react";
import Link from "next/link";
import { useRouter } from "next/navigation";
import { Mail, Paperclip, Search, Upload } from "lucide-react";
import { FormError } from "@/components/field";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { api } from "@/lib/api";
import type { AnalysisSummary, GmailStatus } from "@/lib/types";
import { cn } from "@/lib/utils";

const MAX_BYTES = 5 * 1024 * 1024;
type Tab = "paste" | "upload" | "gmail";

interface GmailMessage {
  id: string;
  from: string;
  subject: string;
  date: string;
  snippet: string;
}

export function NewAnalysis() {
  const router = useRouter();
  const [tab, setTab] = useState<Tab>("paste");
  const [raw, setRaw] = useState("");
  const [file, setFile] = useState<File | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [gmail, setGmail] = useState<GmailStatus | null>(null);
  const tabRefs = useRef<Record<Tab, HTMLButtonElement | null>>({ paste: null, upload: null, gmail: null });

  useEffect(() => {
    api<GmailStatus>("/gmail/status").then(setGmail).catch(() => setGmail(null));
  }, []);

  const tabs: { id: Tab; label: string; icon: typeof Paperclip }[] = [
    { id: "paste", label: "Paste source", icon: Paperclip },
    { id: "upload", label: "Upload .eml", icon: Upload },
    ...(gmail?.configured ? [{ id: "gmail" as Tab, label: "From Gmail", icon: Mail }] : []),
  ];

  async function submit(body: { raw: string; filename?: string }) {
    setBusy(true);
    setError(null);
    try {
      const a = await api<AnalysisSummary>("/analyses", { json: body });
      router.push(`/analyses/${a.id}`);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Something went wrong");
      setBusy(false);
    }
  }

  function onTabKey(e: React.KeyboardEvent, index: number) {
    if (e.key !== "ArrowRight" && e.key !== "ArrowLeft") return;
    const next = tabs[(index + (e.key === "ArrowRight" ? 1 : tabs.length - 1)) % tabs.length].id;
    setTab(next);
    tabRefs.current[next]?.focus();
  }

  return (
    <div className="max-w-3xl">
      <div role="tablist" aria-label="How to submit the email" className="mb-4 flex flex-wrap gap-1 border-b border-border">
        {tabs.map((t, i) => (
          <button
            key={t.id}
            ref={(el) => {
              tabRefs.current[t.id] = el;
            }}
            role="tab"
            id={`tab-${t.id}`}
            aria-selected={tab === t.id}
            aria-controls={`panel-${t.id}`}
            tabIndex={tab === t.id ? 0 : -1}
            onClick={() => setTab(t.id)}
            onKeyDown={(e) => onTabKey(e, i)}
            className={cn(
              "-mb-px flex h-11 items-center gap-2 border-b-2 px-3 text-sm transition-colors duration-200 focus-visible:ring-2 focus-visible:ring-ring focus-visible:outline-none",
              tab === t.id ? "border-primary text-foreground" : "border-transparent text-muted-foreground hover:text-foreground",
            )}
          >
            <t.icon aria-hidden className="size-4" /> {t.label}
          </button>
        ))}
      </div>

      <FormError message={error} />

      {tab === "paste" && (
        <form
          id="panel-paste"
          role="tabpanel"
          aria-labelledby="tab-paste"
          className="mt-3 grid gap-3"
          onSubmit={(e) => {
            e.preventDefault();
            submit({ raw });
          }}
        >
          <label htmlFor="raw" className="text-sm font-medium">
            Raw email source
          </label>
          <p id="raw-hint" className="-mt-2 text-xs text-muted-foreground">
            Include the headers. In Gmail use More &rsaquo; Show original, in Outlook File &rsaquo; Properties &rsaquo; Internet headers plus the body.
          </p>
          <textarea
            id="raw"
            aria-describedby="raw-hint"
            value={raw}
            onChange={(e) => setRaw(e.target.value)}
            spellCheck={false}
            rows={16}
            className="min-h-64 w-full rounded-md border border-input bg-input/30 p-3 font-mono text-xs leading-relaxed outline-none focus-visible:border-ring focus-visible:ring-3 focus-visible:ring-ring/50"
            placeholder={"Received: from ...\nFrom: ...\nSubject: ...\n\n..."}
          />
          <Button type="submit" size="lg" className="h-11 justify-self-start px-4" disabled={busy || !raw.trim()}>
            {busy ? "Submitting…" : "Analyze email"}
          </Button>
        </form>
      )}

      {tab === "upload" && (
        <form
          id="panel-upload"
          role="tabpanel"
          aria-labelledby="tab-upload"
          className="mt-3 grid gap-3"
          onSubmit={async (e) => {
            e.preventDefault();
            if (!file) return;
            if (file.size > MAX_BYTES) return setError("Emails up to 5 MB can be analyzed.");
            submit({ raw: await file.text(), filename: file.name });
          }}
        >
          <label htmlFor="eml" className="text-sm font-medium">
            Email file (.eml)
          </label>
          <input
            id="eml"
            type="file"
            accept=".eml,.txt,message/rfc822"
            onChange={(e) => setFile(e.target.files?.[0] ?? null)}
            className="text-sm file:mr-3 file:h-11 file:cursor-pointer file:rounded-md file:border file:border-border file:bg-secondary file:px-4 file:text-sm file:text-foreground"
          />
          <p className="text-xs text-muted-foreground">Up to 5 MB. Attachments are recorded by name, type and hash only. They&apos;re never opened.</p>
          <Button type="submit" size="lg" className="h-11 justify-self-start px-4" disabled={busy || !file}>
            {busy ? "Submitting…" : "Analyze file"}
          </Button>
        </form>
      )}

      {tab === "gmail" && gmail && (
        <div id="panel-gmail" role="tabpanel" aria-labelledby="tab-gmail" className="mt-3">
          {gmail.connected ? <GmailPicker email={gmail.email} /> : (
            <p className="text-sm text-muted-foreground">
              Connect Gmail in <Link href="/settings" className="text-primary underline-offset-4 hover:underline">Settings</Link> to pick a message from your inbox.
            </p>
          )}
        </div>
      )}
    </div>
  );
}

function GmailPicker({ email }: { email: string | null }) {
  const router = useRouter();
  const [q, setQ] = useState("in:inbox");
  const [messages, setMessages] = useState<GmailMessage[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busyId, setBusyId] = useState<string | null>(null);

  async function load(query: string) {
    setError(null);
    setMessages(null);
    try {
      setMessages(await api<GmailMessage[]>(`/gmail/messages?q=${encodeURIComponent(query)}`));
    } catch (err) {
      setError(err instanceof Error ? err.message : "Something went wrong");
      setMessages([]);
    }
  }

  useEffect(() => {
    load("in:inbox");
  }, []);

  return (
    <div className="grid gap-3">
      <p className="text-xs text-muted-foreground">Connected as {email}. PhishGuard reads only the message you choose.</p>
      <form
        role="search"
        className="flex gap-2"
        onSubmit={(e) => {
          e.preventDefault();
          load(q);
        }}
      >
        <label htmlFor="gmail-q" className="sr-only">Search Gmail</label>
        <Input id="gmail-q" value={q} onChange={(e) => setQ(e.target.value)} className="h-11 px-3" />
        <Button type="submit" variant="outline" size="lg" className="h-11">
          <Search aria-hidden /> Search
        </Button>
      </form>
      <FormError message={error} />
      {messages === null ? (
        <p className="text-sm text-muted-foreground">Loading messages…</p>
      ) : messages.length === 0 ? (
        !error && <p className="text-sm text-muted-foreground">No messages match.</p>
      ) : (
        <ul className="grid gap-2">
          {messages.map((m) => (
            <li key={m.id} className="flex flex-wrap items-center gap-3 rounded-lg border border-border p-3">
              <div className="min-w-0 flex-1">
                <p className="truncate text-sm font-medium">{m.subject || "(no subject)"}</p>
                <p className="truncate font-mono text-xs text-muted-foreground">{m.from}</p>
                <p className="mt-1 line-clamp-1 text-xs text-muted-foreground">{m.snippet}</p>
              </div>
              <Button
                variant="outline"
                size="lg"
                className="h-11"
                disabled={busyId !== null}
                onClick={async () => {
                  setBusyId(m.id);
                  try {
                    const a = await api<AnalysisSummary>("/gmail/import", { json: { message_id: m.id } });
                    router.push(`/analyses/${a.id}`);
                  } catch (err) {
                    setError(err instanceof Error ? err.message : "Something went wrong");
                    setBusyId(null);
                  }
                }}
              >
                {busyId === m.id ? "Importing…" : "Analyze"}
              </Button>
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}
