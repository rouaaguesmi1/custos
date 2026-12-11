"use client";
import { Bot } from "lucide-react";
import Link from "next/link";
import { useState } from "react";
import { PageTitle } from "@/components/shell";
import { Empty, ErrorState, Loading } from "@/components/states";
import { StatusBadge } from "@/components/ui/badge";
import { Card, Panel } from "@/components/ui/card";
import { useApi } from "@/lib/api";
import type { AgentStat, Llm } from "@/lib/types";
import { cn, inv, ms, when, invHref } from "@/lib/utils";

const rate = (a: AgentStat) => (a.completed + a.failed ? Math.round((a.completed / (a.completed + a.failed)) * 100) : null);

export default function Agents() {
  const { data, error, loading, reload } = useApi<{ llm: Llm; agents: AgentStat[] }>("/agents");
  const [name, setName] = useState("Detection Agent");
  if (loading) return <Loading rows={6} />;
  if (!data) return <ErrorState message={error ?? "No data"} retry={reload} />;
  const agent = data.agents.find((a) => a.name === name) ?? data.agents[0];

  return (
    <>
      <PageTitle title="Agent Management" subtitle={`Provider: ${data.llm.provider} · Model: ${data.llm.model} · ${data.llm.detail}`} />
      <div className="grid gap-4 lg:grid-cols-[380px_1fr]">
        <div className="space-y-3">
          {data.agents.map((a) => (
            <button key={a.name} onClick={() => setName(a.name)} className="block w-full text-left" aria-pressed={a.name === agent.name}>
              <Card className={cn("p-4 transition", a.name === agent.name && "border-cyan/60 bg-blue/10")}>
                <div className="flex items-center gap-3">
                  <span className="grid size-9 place-items-center rounded-xl bg-cyan/10 text-cyan"><Bot className="size-4" /></span>
                  <span className="flex-1 text-sm font-medium">{a.name}</span>
                  <StatusBadge value={a.status} />
                </div>
                <div className="mt-3 h-1.5 rounded-full bg-white/5"><div className="h-1.5 rounded-full bg-ok" style={{ width: `${rate(a) ?? 0}%` }} /></div>
                <p className="mt-2 text-xs text-muted">{a.completed} completed · {a.failed} failed · {ms(a.avg_duration_ms)} average</p>
              </Card>
            </button>
          ))}
        </div>
        <Panel title={agent.name} hint={agent.task}>
          <div className="grid grid-cols-2 gap-3 xl:grid-cols-3">
            {[["Tasks completed", agent.completed], ["Failures", agent.failed], ["Success rate", rate(agent) == null ? "—" : `${rate(agent)}%`], ["Average execution", ms(agent.avg_duration_ms)], ["LLM narratives", agent.llm_runs], ["LLM fallbacks", agent.fallbacks]].map(([label, value]) => (
              <div key={label} className="rounded-2xl border border-line p-4"><p className="text-xs text-muted">{label}</p><p className="mt-1 text-2xl font-semibold">{value}</p></div>
            ))}
          </div>
          <h3 className="mb-2 mt-5 text-sm text-muted">Recent activity</h3>
          {!agent.recent.length ? <Empty title="This agent has not run yet" hint="Agents run when you investigate an incident." /> : (
            <ul className="space-y-2">
              {agent.recent.map((r, i) => (
                <li key={i} className="flex flex-wrap items-center gap-2 rounded-2xl border border-line p-3 text-sm">
                  <Link href={invHref(r.investigation_id)} className="font-mono text-xs text-cyan">{inv(r.investigation_id)}</Link>
                  <span className="min-w-0 flex-1">{r.summary}</span>
                  <StatusBadge value={r.status} /><span className="text-xs text-muted">{when(r.at)}</span>
                </li>
              ))}
            </ul>
          )}
        </Panel>
      </div>
    </>
  );
}
