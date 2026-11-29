"use client";

import { useEffect, useState } from "react";
import { useSearchParams } from "next/navigation";
import { Download, ShieldCheck, ShieldOff } from "lucide-react";
import { CopyButton } from "@/components/copy-button";
import { Field, FormError } from "@/components/field";
import { useSession } from "@/components/session";
import { Button, buttonVariants } from "@/components/ui/button";
import { api } from "@/lib/api";
import type { GmailStatus } from "@/lib/types";

function Section({ title, description, children }: { title: string; description?: string; children: React.ReactNode }) {
  return (
    <section className="grid gap-4 border-b border-border py-6 first:pt-0 md:grid-cols-[16rem_1fr] md:gap-8">
      <div>
        <h2 className="text-sm font-medium">{title}</h2>
        {description && <p className="mt-1 text-sm text-muted-foreground">{description}</p>}
      </div>
      <div className="max-w-md">{children}</div>
    </section>
  );
}

function errorText(err: unknown): string {
  return err instanceof Error ? err.message : "Something went wrong";
}

function TwoFactor() {
  const { user, refresh } = useSession();
  const [setup, setSetup] = useState<{ secret: string; qr: string } | null>(null);
  const [codes, setCodes] = useState<string[] | null>(null);
  const [code, setCode] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  async function run(fn: () => Promise<void>) {
    setBusy(true);
    setError(null);
    try {
      await fn();
    } catch (err) {
      setError(errorText(err));
    } finally {
      setBusy(false);
    }
  }

  if (!user) return null;

  if (codes) {
    return (
      <div className="grid gap-4">
        <p className="text-sm">
          Two-factor sign-in is on. Save these recovery codes somewhere safe. Each one works once, and this is the only
          time they&apos;re shown.
        </p>
        <ul className="grid grid-cols-2 gap-2 rounded-md border border-border bg-muted p-3 font-mono text-sm">
          {codes.map((c) => (
            <li key={c}>{c}</li>
          ))}
        </ul>
        <div className="flex flex-wrap gap-2">
          <CopyButton text={codes.join("\n")} label="Copy codes" />
          <Button size="lg" className="h-11" onClick={() => setCodes(null)}>
            I&apos;ve saved them
          </Button>
        </div>
      </div>
    );
  }

  if (user.totp_enabled) {
    return (
      <form
        className="grid gap-4"
        onSubmit={(e) => {
          e.preventDefault();
          run(async () => {
            await api("/auth/totp/disable", { json: { password } });
            setPassword("");
            await refresh();
          });
        }}
      >
        <p className="flex items-center gap-2 text-sm">
          <ShieldCheck aria-hidden className="size-4 text-verdict-safe" /> Two-factor sign-in is on.
        </p>
        <FormError message={error} />
        <Field label="Password" type="password" autoComplete="current-password" hint="Enter your password to turn it off." value={password} onChange={(e) => setPassword(e.target.value)} />
        <Button type="submit" variant="destructive" size="lg" className="h-11 justify-self-start" disabled={busy || !password}>
          Turn off two-factor sign-in
        </Button>
      </form>
    );
  }

  if (setup) {
    return (
      <form
        className="grid gap-4"
        onSubmit={(e) => {
          e.preventDefault();
          run(async () => {
            const r = await api<{ recovery_codes: string[] }>("/auth/totp/enable", { json: { code } });
            setSetup(null);
            setCode("");
            setCodes(r.recovery_codes);
            await refresh();
          });
        }}
      >
        <p className="text-sm">Scan this with an authenticator app, then enter the 6-digit code it shows.</p>
        {/* eslint-disable-next-line @next/next/no-img-element -- server-generated SVG data URI */}
        <img src={setup.qr} alt="QR code for your authenticator app" width={180} height={180} className="rounded-md bg-white p-2" />
        <p className="text-xs text-muted-foreground">
          Can&apos;t scan? Enter this key by hand: <span className="font-mono break-all text-foreground">{setup.secret.match(/.{1,4}/g)?.join(" ")}</span>
        </p>
        <FormError message={error} />
        <Field label="Authentication code" inputMode="numeric" autoComplete="one-time-code" className="font-mono tracking-widest" value={code} onChange={(e) => setCode(e.target.value)} />
        <div className="flex flex-wrap gap-2">
          <Button type="submit" size="lg" className="h-11" disabled={busy || !code}>
            Turn on
          </Button>
          <Button type="button" variant="ghost" size="lg" className="h-11" onClick={() => setSetup(null)}>
            Cancel
          </Button>
        </div>
      </form>
    );
  }

  return (
    <div className="grid gap-4">
      <p className="flex items-center gap-2 text-sm">
        <ShieldOff aria-hidden className="size-4 text-verdict-suspicious" /> Two-factor sign-in is off.
      </p>
      <FormError message={error} />
      <Button size="lg" className="h-11 justify-self-start" disabled={busy} onClick={() => run(async () => setSetup(await api("/auth/totp/setup", { method: "POST" })))}>
        Set up two-factor sign-in
      </Button>
    </div>
  );
}

function Invites() {
  const [email, setEmail] = useState("");
  const [created, setCreated] = useState<{ email: string; url: string; expires: string } | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      const r = await api<{ email: string; path: string; expires_at: string }>("/admin/invites", { json: { email } });
      setCreated({ email: r.email, url: `${window.location.origin}${r.path}`, expires: new Date(r.expires_at).toLocaleDateString() });
      setEmail("");
    } catch (err) {
      setError(errorText(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="grid gap-4">
      <form onSubmit={submit} className="grid gap-4" noValidate>
        <FormError message={error} />
        <Field label="Email to invite" type="email" autoComplete="off" value={email} onChange={(e) => setEmail(e.target.value)} />
        <Button type="submit" size="lg" className="h-11 justify-self-start" disabled={busy || !email}>
          Create invite link
        </Button>
      </form>
      {created && (
        <div className="grid gap-2 rounded-md border border-border bg-muted p-3">
          <p className="text-sm">
            Invite link for <span className="font-medium">{created.email}</span>, valid until {created.expires}. Send it yourself. It&apos;s shown only once.
          </p>
          <code className="font-mono text-xs break-all text-muted-foreground">{created.url}</code>
          <CopyButton text={created.url} label="Copy link" />
        </div>
      )}
    </div>
  );
}

const GMAIL_RESULT: Record<string, { ok: boolean; text: string }> = {
  connected: { ok: true, text: "Gmail is connected." },
  cancelled: { ok: false, text: "Gmail wasn't connected because access wasn't granted." },
  expired: { ok: false, text: "That Gmail sign-in link expired. Try connecting again." },
  error: { ok: false, text: "Gmail couldn't be connected. Try again." },
};

function GmailSection() {
  const [status, setStatus] = useState<GmailStatus | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const result = GMAIL_RESULT[useSearchParams().get("gmail") ?? ""];

  useEffect(() => {
    api<GmailStatus>("/gmail/status").then(setStatus).catch((err) => setError(errorText(err)));
  }, []);

  if (!status) return error ? <FormError message={error} /> : <p className="text-sm text-muted-foreground">Loading…</p>;
  if (!status.configured) {
    return <p className="text-sm text-muted-foreground">Gmail import isn&apos;t set up on this server. An admin can add a Google OAuth client to turn it on.</p>;
  }
  return (
    <div className="grid gap-4">
      {result && (
        <p role="status" className={result.ok ? "text-sm text-verdict-safe" : "text-sm text-verdict-suspicious"}>
          {result.text}
        </p>
      )}
      <FormError message={error} />
      {status.connected ? (
        <>
          <p className="text-sm">Connected as <span className="font-mono">{status.email}</span>. PhishGuard can read messages only when you pick one to analyze.</p>
          <Button
            variant="outline"
            size="lg"
            className="h-11 justify-self-start"
            disabled={busy}
            onClick={async () => {
              setBusy(true);
              try {
                await api("/gmail/disconnect", { method: "POST" });
                setStatus({ ...status, connected: false, email: null });
              } catch (err) {
                setError(errorText(err));
              } finally {
                setBusy(false);
              }
            }}
          >
            Disconnect Gmail
          </Button>
        </>
      ) : (
        <>
          <p className="text-sm">Pick suspicious messages straight from your inbox. PhishGuard asks Google for read-only access and opens a message only when you choose it.</p>
          <Button
            size="lg"
            className="h-11 justify-self-start"
            disabled={busy}
            onClick={async () => {
              setBusy(true);
              try {
                const { url } = await api<{ url: string }>("/gmail/connect", { method: "POST" });
                window.location.assign(url);
              } catch (err) {
                setError(errorText(err));
                setBusy(false);
              }
            }}
          >
            Connect Gmail
          </Button>
        </>
      )}
    </div>
  );
}

function YourData() {
  const { signOut } = useSession();
  const [password, setPassword] = useState("");
  const [confirm, setConfirm] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  return (
    <div className="grid gap-6">
      <div className="grid gap-2">
        <p className="text-sm">Download everything PhishGuard holds about you as a JSON file: your account, every analysis with its stored email, and invites you sent.</p>
        <a href="/api/account/export" download className={buttonVariants({ variant: "outline", size: "lg", className: "h-11 justify-self-start" })}>
          <Download aria-hidden /> Download my data
        </a>
      </div>
      <form
        className="grid gap-4 rounded-md border border-destructive/40 p-4"
        onSubmit={async (e) => {
          e.preventDefault();
          setBusy(true);
          setError(null);
          try {
            await api("/account/delete", { json: { password, confirm } });
            await signOut();
          } catch (err) {
            setError(errorText(err));
            setBusy(false);
          }
        }}
      >
        <div>
          <h3 className="text-sm font-medium">Delete account</h3>
          <p className="mt-1 text-sm text-muted-foreground">This deletes your account, every analysis and stored email, and your Gmail connection right away. It can&apos;t be undone.</p>
        </div>
        <FormError message={error} />
        <Field label="Password" type="password" autoComplete="current-password" value={password} onChange={(e) => setPassword(e.target.value)} />
        <Field label='Type DELETE to confirm' autoComplete="off" value={confirm} onChange={(e) => setConfirm(e.target.value)} />
        <Button type="submit" variant="destructive" size="lg" className="h-11 justify-self-start" disabled={busy || !password || confirm !== "DELETE"}>
          {busy ? "Deleting…" : "Delete my account"}
        </Button>
      </form>
    </div>
  );
}

export function SettingsPanel() {
  const { user } = useSession();
  if (!user) return <p className="text-sm text-muted-foreground">Loading…</p>;
  return (
    <div>
      <Section title="Account">
        <dl className="grid grid-cols-[6rem_1fr] gap-y-2 text-sm">
          <dt className="text-muted-foreground">Email</dt>
          <dd className="break-all">{user.email}</dd>
          <dt className="text-muted-foreground">Role</dt>
          <dd>{user.is_admin ? "Admin" : "Analyst"}</dd>
        </dl>
      </Section>
      <Section title="Two-factor sign-in" description="Ask for a code from an authenticator app each time you sign in.">
        <TwoFactor />
      </Section>
      {user.is_admin && (
        <Section title="Invite people" description="PhishGuard is invite-only. Links expire after 7 days and work once.">
          <Invites />
        </Section>
      )}
      <Section title="Gmail" description="Optional. Import messages from your inbox instead of pasting them.">
        <GmailSection />
      </Section>
      <Section title="Your data" description="Analyses are deleted automatically 90 days after you submit them.">
        <YourData />
      </Section>
    </div>
  );
}
