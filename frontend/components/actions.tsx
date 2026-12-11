"use client";
import { Check, X } from "lucide-react";
import Link from "next/link";
import { useState, useSyncExternalStore } from "react";
import { api } from "@/lib/api";
import type { Action } from "@/lib/types";
import { inv, when, invHref } from "@/lib/utils";
import { ErrorState, Success } from "./states";
import { Badge, StatusBadge } from "./ui/badge";
import { Button } from "./ui/button";
import { Input } from "./ui/input";

let current = "";
const listeners = new Set<() => void>();
const subscribe = (listener: () => void) => { listeners.add(listener); return () => { listeners.delete(listener); }; };
const read = () => {
  if (!current) { try { current = localStorage.getItem("custos.analyst") ?? ""; } catch {} }
  return current;
};
const write = (value: string) => {
  current = value;
  try { localStorage.setItem("custos.analyst", value); } catch {}
  listeners.forEach((listener) => listener());
};

export function useAnalyst() {
  return [useSyncExternalStore(subscribe, read, () => ""), write] as const;
}

export function ActionList({ actions, onChange, showLink }: { actions: Action[]; onChange: () => void; showLink?: boolean }) {
  const [analyst, setAnalyst] = useAnalyst();
  const [notes, setNotes] = useState<Record<number, string>>({});
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState<{ ok: boolean; text: string } | null>(null);
  const named = analyst.trim().length >= 2;
  const pending = actions.some((a) => a.status === "pending");

  const decide = async (action: Action, decision: "approve" | "reject") => {
    setBusy(true); setMessage(null);
    try {
      const result = await api<Action>(`/responses/${action.id}/decision`, { method: "POST", body: { decision, analyst, note: notes[action.id] ?? "" } });
      setMessage({ ok: true, text: result.status === "executed" ? result.outcome : `Rejected: ${action.title}` });
    } catch (e) {
      setMessage({ ok: false, text: (e as Error).message });
    } finally {
      setBusy(false); onChange();
    }
  };

  return (
    <div className="space-y-3">
      {pending && (
        <div className="flex flex-wrap items-center gap-3 rounded-2xl border border-warn/30 bg-warn/10 p-3 text-sm">
          <label htmlFor="analyst" className="text-warn">Human authorization required. Analyst name:</label>
          <Input id="analyst" value={analyst} onChange={(e) => setAnalyst(e.target.value)} placeholder="Your name" maxLength={80} />
          <span className="text-xs text-muted">CUSTOS never changes your systems itself: approving gives you the exact steps to apply.</span>
        </div>
      )}
      {message && (message.ok ? <Success message={message.text} /> : <ErrorState message={message.text} />)}
      {actions.map((a) => (
        <article key={a.id} className="rounded-2xl border border-line p-4">
          <div className="flex flex-wrap items-center gap-2">
            <h3 className="flex-1 text-sm font-medium">{a.title}</h3>
            <Badge tone={a.risk_level}>{a.risk_level} disruption</Badge>
            <StatusBadge value={a.status} />
          </div>
          <dl className="mt-3 grid gap-3 text-xs md:grid-cols-3">
            <div><dt className="text-muted">Justification</dt><dd>{a.justification}</dd></div>
            <div><dt className="text-muted">Expected impact</dt><dd>{a.expected_impact}</dd></div>
            <div><dt className="text-muted">Operational risk</dt><dd>{a.operational_risk}</dd></div>
          </dl>
          <p className="mt-2 text-xs text-muted">
            Evidence {a.evidence_refs.join(", ") || "—"}
            {showLink && <> · <Link className="text-cyan hover:underline" href={invHref(a.investigation_id)}>{inv(a.investigation_id)}</Link></>}
          </p>
          {a.status === "pending" ? (
            <div className="mt-3 flex flex-wrap gap-2">
              <Input aria-label={`Note for ${a.title}`} placeholder="Decision note (optional)" maxLength={500} className="min-w-40 flex-1" value={notes[a.id] ?? ""} onChange={(e) => setNotes({ ...notes, [a.id]: e.target.value })} />
              <Button variant="success" disabled={busy || !named} onClick={() => decide(a, "approve")}><Check />Approve</Button>
              <Button variant="danger" disabled={busy || !named} onClick={() => decide(a, "reject")}><X />Reject</Button>
            </div>
          ) : (
            <p className="mt-3 rounded-xl bg-white/[0.04] p-2 text-xs">{a.outcome} — {a.decided_by}, {when(a.decided_at)}{a.decision_note && ` · “${a.decision_note}”`}</p>
          )}
        </article>
      ))}
    </div>
  );
}
