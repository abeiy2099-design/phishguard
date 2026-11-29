"use client";

import { useEffect, useRef, useState } from "react";
import { useRouter, useSearchParams } from "next/navigation";
import { AuthCard } from "@/components/auth-card";
import { Field, FormError } from "@/components/field";
import { Button } from "@/components/ui/button";
import { api, ApiError, safeNext } from "@/lib/api";

export function LoginForm() {
  const router = useRouter();
  const next = safeNext(useSearchParams().get("next"));
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [code, setCode] = useState("");
  const [step, setStep] = useState<"password" | "totp">("password");
  const [useRecovery, setUseRecovery] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const codeRef = useRef<HTMLInputElement>(null);

  useEffect(() => {
    api<{ needs_setup: boolean }>("/auth/setup")
      .then((r) => r.needs_setup && router.replace("/register"))
      .catch(() => {});
  }, [router]);

  useEffect(() => {
    if (step === "totp") codeRef.current?.focus();
  }, [step, useRecovery]);

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      const extra = step === "totp" ? (useRecovery ? { recovery_code: code } : { totp_code: code }) : {};
      await api("/auth/login", { json: { email, password, ...extra } });
      router.replace(next);
      router.refresh();
    } catch (err) {
      if (err instanceof ApiError && err.message === "totp_required") {
        setStep("totp");
      } else {
        setError(err instanceof Error ? err.message : "Something went wrong");
      }
    } finally {
      setBusy(false);
    }
  }

  return (
    <AuthCard
      title={step === "password" ? "Sign in" : "Two-factor sign-in"}
      description={
        step === "password"
          ? undefined
          : useRecovery
            ? "Enter one of the recovery codes you saved when you turned on two-factor sign-in."
            : "Enter the 6-digit code from your authenticator app."
      }
    >
      <form onSubmit={submit} className="grid gap-4" noValidate>
        <FormError message={error} />
        {step === "password" ? (
          <>
            <Field label="Email" type="email" autoComplete="username" required value={email} onChange={(e) => setEmail(e.target.value)} autoFocus />
            <Field label="Password" type="password" autoComplete="current-password" required value={password} onChange={(e) => setPassword(e.target.value)} />
          </>
        ) : (
          <Field
            ref={codeRef}
            key={useRecovery ? "recovery" : "totp"}
            label={useRecovery ? "Recovery code" : "Authentication code"}
            inputMode={useRecovery ? "text" : "numeric"}
            autoComplete="one-time-code"
            className="font-mono tracking-widest"
            required
            value={code}
            onChange={(e) => setCode(e.target.value)}
          />
        )}
        <Button type="submit" size="lg" className="h-11" disabled={busy}>
          {busy ? "Signing in…" : step === "password" ? "Sign in" : "Verify"}
        </Button>
        {step === "totp" && (
          <button
            type="button"
            className="min-h-11 text-sm text-muted-foreground underline-offset-4 hover:text-foreground hover:underline"
            onClick={() => {
              setUseRecovery((v) => !v);
              setCode("");
              setError(null);
            }}
          >
            {useRecovery ? "Use your authenticator app instead" : "Use a recovery code instead"}
          </button>
        )}
      </form>
      <p className="mt-5 text-xs text-muted-foreground">PhishGuard is invite-only. Ask your admin for an invite link.</p>
    </AuthCard>
  );
}
