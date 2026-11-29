"use client";

import { useEffect, useState } from "react";
import { CircleCheck, CircleAlert, CircleDashed } from "lucide-react";
import { api } from "@/lib/api";

type State = "checking" | "ok" | "down";

const LABEL: Record<State, string> = { checking: "Checking API", ok: "API online", down: "API unreachable" };

export function ApiStatus() {
  const [state, setState] = useState<State>("checking");

  useEffect(() => {
    let active = true;
    const check = async () => {
      try {
        const r = await api<{ status: string }>("/health");
        if (active) setState(r.status === "ok" ? "ok" : "down");
      } catch {
        if (active) setState("down");
      }
    };
    check();
    const id = setInterval(check, 30_000);
    return () => {
      active = false;
      clearInterval(id);
    };
  }, []);

  const Icon = state === "ok" ? CircleCheck : state === "down" ? CircleAlert : CircleDashed;
  const color = state === "ok" ? "text-verdict-safe" : state === "down" ? "text-verdict-phishing" : "text-muted-foreground";

  return (
    <p role="status" aria-atomic="true" className="flex items-center gap-2 text-xs text-muted-foreground">
      <Icon aria-hidden className={`size-3.5 ${color}`} />
      {LABEL[state]}
    </p>
  );
}
