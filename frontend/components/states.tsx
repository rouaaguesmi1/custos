import { AlertTriangle, CheckCircle2, Inbox } from "lucide-react";
import { Button } from "./ui/button";

export const Loading = ({ rows = 4 }: { rows?: number }) => (
  <div role="status" aria-label="Loading" className="space-y-3">
    {Array.from({ length: rows }, (_, i) => <div key={i} className="h-10 animate-pulse rounded-2xl bg-white/[0.05]" />)}
  </div>
);
export const ErrorState = ({ message, retry }: { message: string; retry?: () => void }) => (
  <div role="alert" className="flex flex-wrap items-center gap-3 rounded-2xl border border-crit/30 bg-crit/10 p-4 text-sm text-crit">
    <AlertTriangle className="size-4" /> <span className="flex-1">{message}</span>
    {retry && <Button size="sm" variant="outline" onClick={retry}>Retry</Button>}
  </div>
);
export const Empty = ({ title, hint }: { title: string; hint?: string }) => (
  <div className="flex flex-col items-center gap-2 py-10 text-center">
    <Inbox className="size-7 text-muted" />
    <p className="text-sm">{title}</p>
    {hint && <p className="max-w-sm text-xs text-muted">{hint}</p>}
  </div>
);
export const Success = ({ message }: { message: string }) => (
  <div role="status" className="flex items-center gap-2 rounded-2xl border border-ok/30 bg-ok/10 p-3 text-sm text-ok">
    <CheckCircle2 className="size-4" /> {message}
  </div>
);
