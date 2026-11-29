"use client";

import { useEffect, useState } from "react";
import Link from "next/link";
import { useRouter, useSearchParams } from "next/navigation";
import { AuthCard } from "@/components/auth-card";
import { Field, FormError } from "@/components/field";
import { Button } from "@/components/ui/button";
import { api } from "@/lib/api";

export function RegisterForm() {
  const router = useRouter();
  const invite = useSearchParams().get("invite");
  const [needsSetup, setNeedsSetup] = useState<boolean | null>(null);
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    api<{ needs_setup: boolean }>("/auth/setup")
      .then((r) => setNeedsSetup(r.needs_setup))
      .catch(() => setNeedsSetup(false));
  }, []);

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      await api("/auth/register", { json: { email, password, ...(invite ? { invite } : {}) } });
      router.replace("/analyses");
      router.refresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Something went wrong");
    } finally {
      setBusy(false);
    }
  }

  if (needsSetup === null) return <AuthCard title="Create account" description="Loading…" />;

  if (!needsSetup && !invite) {
    return (
      <AuthCard title="Invite needed" description="PhishGuard is invite-only. Ask your admin to send you an invite link.">
        <Link href="/login" className="text-sm text-primary underline-offset-4 hover:underline">
          Back to sign in
        </Link>
      </AuthCard>
    );
  }

  return (
    <AuthCard
      title={needsSetup ? "Create the admin account" : "Accept your invite"}
      description={
        needsSetup
          ? "This is the first account on this PhishGuard server, so it becomes the admin. You'll invite everyone else."
          : "Use the email address your invite was sent to."
      }
    >
      <form onSubmit={submit} className="grid gap-4" noValidate>
        <FormError message={error} />
        <Field label="Email" type="email" autoComplete="username" required value={email} onChange={(e) => setEmail(e.target.value)} autoFocus />
        <Field
          label="Password"
          type="password"
          autoComplete="new-password"
          required
          minLength={12}
          hint="At least 12 characters. A few random words works well."
          value={password}
          onChange={(e) => setPassword(e.target.value)}
        />
        <Button type="submit" size="lg" className="h-11" disabled={busy}>
          {busy ? "Creating account…" : "Create account"}
        </Button>
        <p className="text-xs text-muted-foreground">
          By creating an account you agree to the{" "}
          <Link href="/legal/terms" className="text-primary underline underline-offset-4">Terms of Service</Link> and{" "}
          <Link href="/legal/privacy" className="text-primary underline underline-offset-4">Privacy Policy</Link>.
        </p>
      </form>
    </AuthCard>
  );
}
