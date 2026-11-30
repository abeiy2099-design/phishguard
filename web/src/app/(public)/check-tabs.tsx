"use client";

import { useState } from "react";
import { cn } from "@/lib/utils";
import { FreeCheck } from "./free-check";
import { SenderCheck } from "./sender-check";

const TABS = [
  { id: "email", label: "Paste the email" },
  { id: "sender", label: "Check a sender" },
] as const;

/** Both panels stay mounted so switching tabs keeps what the visitor typed and their last result. */
export function CheckTabs() {
  const [tab, setTab] = useState<(typeof TABS)[number]["id"]>("email");
  return (
    <div className="grid gap-4">
      <div role="tablist" aria-label="What to check" className="flex w-fit gap-1 rounded-lg border border-border bg-card p-1">
        {TABS.map((t) => (
          <button
            key={t.id}
            id={`tab-${t.id}`}
            type="button"
            role="tab"
            aria-selected={tab === t.id}
            aria-controls={`panel-${t.id}`}
            onClick={() => setTab(t.id)}
            className={cn(
              "min-h-11 rounded-md px-4 text-sm font-medium transition-colors outline-none focus-visible:ring-3 focus-visible:ring-ring/50",
              tab === t.id ? "bg-primary text-primary-foreground" : "text-muted-foreground hover:text-foreground",
            )}
          >
            {t.label}
          </button>
        ))}
      </div>
      <div id="panel-email" role="tabpanel" aria-labelledby="tab-email" hidden={tab !== "email"}>
        <FreeCheck />
      </div>
      <div id="panel-sender" role="tabpanel" aria-labelledby="tab-sender" hidden={tab !== "sender"}>
        <SenderCheck />
      </div>
    </div>
  );
}
