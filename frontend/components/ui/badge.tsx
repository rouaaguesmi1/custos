import * as React from "react";
import { cn, words } from "@/lib/utils";

const tones: Record<string, string> = {
  critical: "text-crit border-crit/30 bg-crit/10", high: "text-high border-high/30 bg-high/10",
  medium: "text-warn border-warn/30 bg-warn/10", low: "text-blue border-blue/30 bg-blue/10",
  ok: "text-ok border-ok/30 bg-ok/10", info: "text-cyan border-cyan/30 bg-cyan/10", neutral: "text-muted border-line bg-white/[0.04]",
};
const statusTone: Record<string, string> = {
  completed: "ok", executed: "ok", ready: "ok", contained_simulated: "ok", contained: "ok", reviewed: "ok", closed: "neutral",
  running: "info", queued: "info", investigating: "info", awaiting_approval: "medium", pending: "medium", degraded: "high",
  failed: "critical", rejected: "neutral", open: "high",
};

export function Badge({ tone = "neutral", className, ...props }: React.ComponentProps<"span"> & { tone?: string }) {
  return <span className={cn("inline-flex items-center gap-1 whitespace-nowrap rounded-full border px-2 py-0.5 text-[11px] font-medium capitalize", tones[tone], className)} {...props} />;
}
export const SeverityBadge = ({ value }: { value: string }) => <Badge tone={value}>{value}</Badge>;
export const StatusBadge = ({ value }: { value: string }) => <Badge tone={statusTone[value] ?? "neutral"}>{value === "contained_simulated" ? "contained" : value === "executed" ? "approved" : words(value)}</Badge>;
export const SimBadge = ({ simulated }: { simulated: boolean }) => <Badge tone={simulated ? "info" : "neutral"} className="uppercase">{simulated ? "sample" : "log"}</Badge>;
