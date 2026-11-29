import { CircleAlert, CircleCheck, Loader, OctagonAlert, TriangleAlert, XCircle } from "lucide-react";
import type { Status, Verdict } from "@/lib/types";
import { cn } from "@/lib/utils";

const VERDICT = {
  phishing: { label: "Phishing", icon: OctagonAlert, cls: "text-verdict-phishing border-verdict-phishing/40 bg-verdict-phishing/10" },
  suspicious: { label: "Suspicious", icon: TriangleAlert, cls: "text-verdict-suspicious border-verdict-suspicious/40 bg-verdict-suspicious/10" },
  safe: { label: "Looks safe", icon: CircleCheck, cls: "text-verdict-safe border-verdict-safe/40 bg-verdict-safe/10" },
} as const;

/** Always icon + text, never color alone. */
export function VerdictBadge({ verdict, status, size = "sm" }: { verdict: Verdict | null; status: Status; size?: "sm" | "lg" }) {
  const base = cn(
    "inline-flex shrink-0 items-center gap-1.5 rounded-md border font-medium whitespace-nowrap",
    size === "lg" ? "px-3 py-1.5 text-base [&_svg]:size-5" : "px-2 py-0.5 text-xs [&_svg]:size-3.5",
  );
  if (status === "failed") {
    return (
      <span className={cn(base, "border-border text-muted-foreground")}>
        <XCircle aria-hidden /> Failed
      </span>
    );
  }
  if (status !== "done" || !verdict) {
    return (
      <span className={cn(base, "border-border text-muted-foreground")}>
        <Loader aria-hidden className="motion-safe:animate-spin" /> Analyzing
      </span>
    );
  }
  const v = VERDICT[verdict];
  return (
    <span className={cn(base, v.cls)}>
      <v.icon aria-hidden /> {v.label}
    </span>
  );
}

const SEVERITY = {
  high: { label: "High", icon: OctagonAlert, cls: "text-verdict-phishing" },
  medium: { label: "Medium", icon: TriangleAlert, cls: "text-verdict-suspicious" },
  low: { label: "Low", icon: CircleAlert, cls: "text-primary" },
  info: { label: "Info", icon: CircleAlert, cls: "text-muted-foreground" },
} as const;

export function SeverityLabel({ severity }: { severity: keyof typeof SEVERITY }) {
  const s = SEVERITY[severity];
  return (
    <span className={cn("inline-flex w-20 shrink-0 items-center gap-1.5 text-xs font-medium", s.cls)}>
      <s.icon aria-hidden className="size-3.5" /> {s.label}
    </span>
  );
}
