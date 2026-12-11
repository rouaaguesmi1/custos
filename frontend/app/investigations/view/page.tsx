"use client";
import { motion } from "framer-motion";
import { Bot, Download, FileText, Fingerprint, Radar, Search, ShieldCheck, Siren } from "lucide-react";
import Link from "next/link";
import { useSearchParams } from "next/navigation";
import { Suspense, useState } from "react";
import { ActionList, useAnalyst } from "@/components/actions";
import { PageTitle } from "@/components/shell";
import { Empty, ErrorState, Loading, Success } from "@/components/states";
import { Badge, SeverityBadge, StatusBadge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, Panel } from "@/components/ui/card";
import { Input, Select } from "@/components/ui/input";
import { api, useApi } from "@/lib/api";
import type { Execution, Investigation } from "@/lib/types";
import { cn, evt, inv, ms, severityColor, when, words, invHref } from "@/lib/utils";

const agents = [
  ["Detection Agent", "Anomaly analysis", Siren],
  ["Investigation Agent", "Context and hypotheses", Search],
  ["Threat Intelligence Agent", "Indicators and ATT&CK", Radar],
  ["Forensics Agent", "Timeline and entities", Fingerprint],
  ["Risk Assessment Agent", "Likelihood and impact", Bot],
  ["Response Agent", "Defensive actions", ShieldCheck],
] as const;
const sources: Record<string, string> = { rules: "Rules and analytics", llm: "LLM narrative", fallback: "LLM failed, rules used" };

export default function Page() {
  return <Suspense fallback={<Loading rows={8} />}><InvestigationDetail /></Suspense>;
}

function InvestigationDetail() {
  const id = useSearchParams().get("id") ?? "";
  const { data, error, loading, reload } = useApi<Investigation>(`/investigations/${id}`);
  const [tab, setTab] = useState("Evidence");
  const [analyst, setAnalyst] = useAnalyst();
  const [verdict, setVerdict] = useState("true_positive");
  const [comment, setComment] = useState("");
  const [feedback, setFeedback] = useState<{ ok: boolean; text: string } | null>(null);

  if (loading) return <Loading rows={8} />;
  if (!data) return <ErrorState message={error ?? "Not found"} retry={reload} />;
  const running = data.status === "queued" || data.status === "running";
  const risk = data.result.risk;

  const send = async () => {
    try {
      await api(`/investigations/${data.id}/feedback`, { method: "POST", body: { analyst, verdict, comment } });
      setComment(""); setFeedback({ ok: true, text: "Feedback recorded" }); reload();
    } catch (e) { setFeedback({ ok: false, text: (e as Error).message }); }
  };

  return (
    <>
      <PageTitle title={`${inv(data.id)} · ${data.title}`} subtitle={`Started ${when(data.started_at)} · ${data.llm_provider} (${data.llm_model})`}>
        <StatusBadge value={data.status} />
        {data.report_markdown && <Button asChild variant="outline"><a href={`/api/investigations/${data.id}/report?download=true`}><Download />Export report</a></Button>}
        {data.incident_id && <Button asChild variant="outline"><Link href={`/graph?incident=${data.incident_id}`}>Attack graph</Link></Button>}
      </PageTitle>
      {error && <div className="mb-3"><ErrorState message={error} retry={reload} /></div>}

      <div className="grid gap-4 xl:grid-cols-[1fr_340px]">
        <Panel title="Agent execution timeline" hint="Concise, evidence-based decisions for each agent">
          <ol className="relative space-y-3">
            {agents.map(([name, label, Icon]) => {
              const runs = data.executions.filter((e) => e.agent === name);
              const run: Execution | undefined = runs[runs.length - 1];
              const status = run?.status ?? (running ? "queued" : "skipped");
              return (
                <motion.li key={name} layout className="flex gap-3">
                  <div className="flex flex-col items-center">
                    <div className={cn("grid size-10 place-items-center rounded-full border", status === "completed" ? "border-cyan/50 bg-cyan/10 text-cyan" : status === "running" ? "animate-pulse border-cyan text-cyan shadow-[0_0_20px_#22d3ee]" : status === "failed" ? "border-crit/50 text-crit" : "border-line text-muted")}><Icon className="size-4" /></div>
                    <div className="w-px flex-1 bg-line" />
                  </div>
                  <div className="min-w-0 flex-1 rounded-2xl border border-line p-4">
                    <div className="flex flex-wrap items-center gap-2">
                      <h3 className="text-sm font-medium">{name}</h3>
                      <StatusBadge value={status} />
                      {run && <span className="ml-auto text-xs text-muted">{ms(run.duration_ms)}{run.confidence != null && ` · confidence ${Math.round(run.confidence * 100)}%`}{runs.length > 1 && ` · attempt ${run.attempt}`}</span>}
                    </div>
                    <p className="mt-1 text-xs text-muted">{run?.task ?? label}</p>
                    {run?.summary && <p className="mt-2 text-sm">{run.summary}</p>}
                    {run?.error && <p className="mt-2 text-xs text-warn">{run.error}</p>}
                    {run && run.findings.length > 0 && (
                      <details className="mt-2 text-xs">
                        <summary className="cursor-pointer text-cyan">{run.findings.length} findings</summary>
                        <ul className="mt-2 list-disc space-y-1 pl-4">{run.findings.map((f, i) => <li key={i}>{f}</li>)}</ul>
                      </details>
                    )}
                    {run?.status === "completed" && (
                      <div className="mt-2 flex flex-wrap items-center gap-1">
                        <Badge tone={run.reasoning_source === "llm" ? "info" : run.reasoning_source === "fallback" ? "medium" : "neutral"} className="normal-case">{sources[run.reasoning_source]}</Badge>
                        {run.evidence_refs.slice(0, 12).map((r) => <button key={r} onClick={() => { setTab("Evidence"); setTimeout(() => document.getElementById(r)?.scrollIntoView({ behavior: "smooth", block: "center" }), 50); }} className="rounded-md bg-white/[0.06] px-1.5 py-0.5 font-mono text-[10px] hover:bg-cyan/20">{r}</button>)}
                        {run.evidence_refs.length > 12 && <span className="text-[10px] text-muted">+{run.evidence_refs.length - 12}</span>}
                      </div>
                    )}
                  </div>
                </motion.li>
              );
            })}
          </ol>
        </Panel>

        <div className="space-y-4">
          <Panel title="Assessment">
            {risk ? (
              <>
                <div className="flex items-end gap-2"><span className="text-5xl font-semibold" style={{ color: severityColor[risk.severity] }}>{risk.score}</span><span className="pb-1 text-muted">/ 100</span><SeverityBadge value={risk.severity} /></div>
                <p className="mt-2 text-sm font-medium">{data.verdict}</p>
                <p className="mt-2 text-sm text-muted">{data.summary}</p>
                <p className="mt-3 text-xs">Likelihood {risk.likelihood} · Impact {risk.impact}</p>
                <details className="mt-2 text-xs"><summary className="cursor-pointer text-cyan">Score factors</summary>
                  <ul className="mt-2 space-y-1">{risk.factors.map((f, i) => <li key={i} className="flex justify-between gap-2"><span>{f.dimension}: {f.label}</span><span>+{f.points}</span></li>)}</ul>
                </details>
                <p className="mt-3 rounded-xl bg-white/[0.04] p-2 text-xs text-muted">{risk.uncertainty}</p>
              </>
            ) : running ? <Loading rows={3} /> : <Empty title="No assessment produced" />}
          </Panel>
          {!!data.result.techniques?.length && (
            <Panel title="ATT&CK hypotheses">
              <ul className="space-y-2 text-sm">{data.result.techniques.map((t) => <li key={t.id}><a href={t.url} target="_blank" rel="noreferrer" className="text-cyan hover:underline">{t.id}</a> {t.name}<p className="text-xs text-muted">{t.basis}</p></li>)}</ul>
            </Panel>
          )}
        </div>
      </div>

      {data.actions.length > 0 && <Panel className="mt-4" title="Recommended response" hint="Nothing executes until you approve it"><ActionList actions={data.actions} onChange={reload} /></Panel>}

      <Card className="mt-4 p-5">
        <div role="tablist" className="mb-4 flex flex-wrap gap-2">
          {["Evidence", "Incident timeline", "Hypotheses and gaps", "Report", "Feedback and history"].map((t) => <Button key={t} role="tab" aria-selected={tab === t} size="sm" variant={tab === t ? "default" : "ghost"} onClick={() => setTab(t)}>{t === "Report" && <FileText />}{t}</Button>)}
        </div>
        {tab === "Evidence" && (data.evidence.length ? (
          <ul className="space-y-2">{data.evidence.map((e) => (
            <li key={e.id} id={e.ref} className="flex flex-wrap items-baseline gap-2 border-b border-line pb-2 text-sm">
              <span className="w-9 font-mono text-cyan">{e.ref}</span><Badge>{words(e.status.replace("-", " "))}</Badge><span className="min-w-0 flex-1">{e.description}</span>
              <span className="text-xs text-muted">{e.agent} · {e.event_ids.slice(0, 4).map((n) => <Link key={n} href={`/monitor?q=EVT-${n}`} className="mr-1 hover:text-cyan">{evt(n)}</Link>)}{e.event_ids.length > 4 && `+${e.event_ids.length - 4}`}</span>
            </li>))}</ul>) : <Empty title="No evidence recorded yet" />)}
        {tab === "Incident timeline" && (data.result.timeline?.length ? (
          <ol className="space-y-3 border-l border-cyan/30 pl-4">{data.result.timeline.map((s, i) => <li key={i} className="text-sm"><span className="mr-2 font-mono text-xs text-muted">{when(s.start)}</span><SeverityBadge value={s.severity} /> <span className="ml-1">{s.label}</span></li>)}</ol>) : <Empty title="No timeline stages" />)}
        {tab === "Hypotheses and gaps" && (
          <div className="grid gap-4 text-sm md:grid-cols-2">
            <div><h3 className="mb-2 text-muted">Hypotheses (unconfirmed)</h3>{data.result.hypotheses?.length ? <ul className="list-disc space-y-1 pl-4">{data.result.hypotheses.map((h) => <li key={h}>{h}</li>)}</ul> : <p>None</p>}</div>
            <div><h3 className="mb-2 text-muted">Missing evidence</h3>{data.result.missing?.length ? <ul className="list-disc space-y-1 pl-4">{data.result.missing.map((h) => <li key={h}>{h}</li>)}</ul> : <p>None listed</p>}</div>
          </div>)}
        {tab === "Report" && (data.report_markdown ? <pre className="max-h-[520px] overflow-auto whitespace-pre-wrap rounded-2xl bg-bg p-4 font-mono text-xs leading-relaxed">{data.report_markdown}</pre> : <Empty title="The report appears when analysis finishes" />)}
        {tab === "Feedback and history" && (
          <div className="space-y-3 text-sm">
            <div className="flex flex-wrap gap-2">
              <Input aria-label="Analyst name" placeholder="Analyst name" value={analyst} onChange={(e) => setAnalyst(e.target.value)} />
              <Select aria-label="Verdict" value={verdict} onChange={(e) => setVerdict(e.target.value)}><option value="true_positive">True positive</option><option value="false_positive">False positive</option><option value="inconclusive">Inconclusive</option></Select>
              <Input aria-label="Comment" placeholder="Comment" className="min-w-48 flex-1" value={comment} onChange={(e) => setComment(e.target.value)} />
              <Button onClick={send} disabled={analyst.trim().length < 2}>Record feedback</Button>
            </div>
            {feedback && (feedback.ok ? <Success message={feedback.text} /> : <ErrorState message={feedback.text} />)}
            {data.feedback.map((f) => <p key={f.id}>{f.analyst}: <b>{words(f.verdict)}</b> {f.comment} <span className="text-xs text-muted">{when(f.created_at)}</span></p>)}
            <h3 className="pt-2 text-muted">Other runs for this incident</h3>
            {data.history.length ? data.history.map((h) => <p key={h.id}><Link className="text-cyan" href={invHref(h.id)}>{inv(h.id)}</Link> · {words(h.status)} · {when(h.started_at)}</p>) : <p>None</p>}
          </div>)}
      </Card>
    </>
  );
}
