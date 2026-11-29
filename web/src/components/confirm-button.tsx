"use client";

import { useState } from "react";
import { Button } from "@/components/ui/button";

/** Two-step inline confirmation for irreversible actions (no browser dialogs). */
export function ConfirmButton({
  label,
  confirmLabel,
  question,
  onConfirm,
}: {
  label: string;
  confirmLabel: string;
  question: string;
  onConfirm: () => Promise<void>;
}) {
  const [asking, setAsking] = useState(false);
  const [busy, setBusy] = useState(false);

  if (!asking) {
    return (
      <Button type="button" variant="outline" size="lg" className="h-11" onClick={() => setAsking(true)}>
        {label}
      </Button>
    );
  }
  return (
    <div role="group" aria-label={question} className="flex flex-wrap items-center gap-2">
      <span className="text-sm">{question}</span>
      <Button
        type="button"
        variant="destructive"
        size="lg"
        className="h-11"
        disabled={busy}
        autoFocus
        onClick={async () => {
          setBusy(true);
          try {
            await onConfirm();
          } finally {
            setBusy(false);
          }
        }}
      >
        {busy ? "Working…" : confirmLabel}
      </Button>
      <Button type="button" variant="ghost" size="lg" className="h-11" onClick={() => setAsking(false)} disabled={busy}>
        Cancel
      </Button>
    </div>
  );
}
