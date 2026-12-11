"use client";
import { Activity, BrainCircuit, ShieldAlert, TriangleAlert } from "lucide-react";
import Link from "next/link";
import { DetectionTrend, Gauge } from "@/components/charts";
import { PageTitle } from "@/components/shell";
import { Empty, ErrorState, Loading } from "@/components/states";
import { Badge, SeverityBadge, SimBadge, StatusBadge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, Panel } from "@/components/ui/card";
import { useApi } from "@/lib/api";
import type { AgentStat, Audit, Incident, SecurityEvent, Severity, Trend } from "@/lib/types";
import { clock, cn, inc, severityColor, when, words, invHref } from "@/lib/utils";

type Dashboard = {
  total_events: number; simulated_events: number; detections: number; incidents: Record<Severity, number>; active_incidents: number;
  active_investigations: number; pending_actions: number; posture: { score: number; label: string; formula: string };
  trend: Trend[]; risk_distribution: { severity: Severity; count: number }[]; recent_events: SecurityEvent[];
  focus: { incident: Incident; timeline: SecurityEvent[] } | null; agents: Pick<AgentStat, "name" | "status" | "completed" | "failed">[]; activity: Audit[];
};

export default function CommandCenter() {
  const { data, error, loading, reload } = useApi<Dashboard>("/dashboard");
  if (loading) return <Loading rows={8} />;
  if (!data) return <ErrorState message={error ?? "No data"} retry={reload} />;
  const kpis = [
    { label: "Security events", value: data.total_events, note: data.simulated_events ? `${data.simulated_events} sample` : "from your logs", icon: Activity, href: "/monitor" },
    { label: "Detections", value: data.detections, note: "flagged events", icon: TriangleAlert, href: "/monitor?flagged=true" },
    { label: "Open incidents", value: data.active_incidents, note: "awaiting resolution", icon: ShieldAlert, href: "/investigations" },
    { label: "Active investigations", value: data.active_investigations, note: `${data.pending_actions} actions to approve`, icon: BrainCircuit, href: data.pending_actions ? "/response" : "/investigations" },
  ];
  const total = data.risk_distribution.reduce((sum, r) => sum + r.count, 0);

  return (
    <>
      <PageTitle title="Command Center" subtitle="Security overview of your monitored systems" />
      {error && <div className="mb-4"><ErrorState message={error} retry={reload} /></div>}
      <div className="grid grid-cols-2 gap-4 xl:grid-cols-4">
        {kpis.map(({ label, value, note, icon: Icon, href }, i) => (
          <Link key={label} href={href}>
            <Card className={cn("h-full p-5 transition hover:-translate-y-0.5", i === 0 && "border-transparent bg-gradient-to-br from-cyan to-blue text-bg shadow-[0_20px_50px_-20px_rgb(34_211_238/0.7)]")}>
              <div className="flex items-center gap-2 text-sm"><Icon className="size-4" />{label}</div>
              <div className="mt-4 text-4xl font-semibold tabular-nums">{value.toLocaleString()}</div>
              <div className={cn("mt-1 text-xs", i === 0 ? "text-bg/70" : "text-muted")}>{note}</div>
            </Card>
          </Link>
        ))}
      </div>

      <div className="mt-4 grid grid-cols-2 gap-4 sm:grid-cols-4">
        {(["critical", "high", "medium", "low"] as const).map((s) => (
          <Card key={s} className="flex items-center justify-between px-5 py-3">
            <span className="flex items-center gap-2 text-sm capitalize"><span className="size-2 rounded-full" style={{ background: severityColor[s] }} />{s} incidents</span>
            <span className="text-xl font-semibold tabular-nums">{data.incidents[s]}</span>
          </Card>
        ))}
      </div>

      <Panel className="mt-4" title={data.focus ? `Incident timeline — ${inc(data.focus.incident.id)}` : "Incident timeline"} hint={data.focus?.incident.title}
        action={data.focus && <Button asChild size="sm" variant="outline"><Link href={data.focus.incident.investigation_id ? invHref(data.focus.incident.investigation_id) : "/investigations"}>Open investigation</Link></Button>}>
        {!data.focus ? <Empty title="No incidents detected" /> : (
          <div className="overflow-x-auto pb-1">
            <ol className="flex min-w-max">
              {data.focus.timeline.map((event, i) => (
                <li key={event.id} className="flex w-48 flex-col items-center">
                  <div className="flex h-20 w-44 flex-col justify-center rounded-2xl border px-3 text-xs" style={{ borderColor: `${severityColor[event.severity]}55`, background: `${severityColor[event.severity]}14` }}>
                    <span className="line-clamp-3">{event.message}</span>
                  </div>
                  <div className="h-8 w-px bg-line" />
                  <div className="relative flex w-full justify-center">
                    {i < data.focus!.timeline.length - 1 && <div className="absolute left-1/2 top-1/2 w-full border-t border-dashed border-cyan/40" />}
                    <div className="relative grid size-8 place-items-center rounded-full bg-raised"><span className="size-2.5 rounded-full bg-cyan shadow-[0_0_10px_#22d3ee]" /></div>
                  </div>
                  <span className="mt-2 rounded-full bg-ink px-3 py-1 font-mono text-[11px] text-bg">{clock(event.timestamp)}</span>
                </li>
              ))}
            </ol>
          </div>
        )}
      </Panel>

      <div className="mt-4 grid gap-4 lg:grid-cols-3">
        <Panel title="Threat detection trend" hint="Flagged events per day (UTC)" className="lg:col-span-2"><DetectionTrend data={data.trend} /></Panel>
        <Panel title="Security posture" hint={data.posture.formula}><Gauge value={data.posture.score} label={data.posture.label} /></Panel>

        <Panel title="Recent security events" className="lg:col-span-2" action={<Button asChild size="sm" variant="ghost"><Link href="/monitor">View all</Link></Button>}>
          <ul className="divide-y divide-line">
            {data.recent_events.map((e) => (
              <li key={e.id}>
                <Link href={`/monitor?q=EVT-${e.id}`} className="flex items-center gap-3 py-2.5 text-sm hover:text-cyan">
                  <span className="w-16 shrink-0 font-mono text-xs text-muted">{clock(e.timestamp)}</span>
                  <span className="min-w-0 flex-1 truncate">{e.message}</span>
                  <SimBadge simulated={e.simulated} />
                  <SeverityBadge value={e.severity} />
                </Link>
              </li>
            ))}
          </ul>
        </Panel>
        <Panel title="Risk distribution" hint="Detections by severity">
          <div className="space-y-4">
            {[...data.risk_distribution].reverse().map((r) => (
              <div key={r.severity}>
                <div className="mb-1 flex justify-between text-xs capitalize"><span>{r.severity}</span><span className="text-muted">{r.count}</span></div>
                <div className="h-2 rounded-full bg-white/5"><div className="h-2 rounded-full" style={{ width: `${total ? (r.count / total) * 100 : 0}%`, background: severityColor[r.severity] }} /></div>
              </div>
            ))}
          </div>
        </Panel>

        <Panel title="Agent status" action={<Button asChild size="sm" variant="ghost"><Link href="/agents">Manage</Link></Button>}>
          <ul className="space-y-3">
            {data.agents.map((a) => (
              <li key={a.name} className="flex items-center justify-between text-sm">
                <span>{a.name}<span className="ml-2 text-xs text-muted">{a.completed} tasks</span></span>
                <StatusBadge value={a.status} />
              </li>
            ))}
          </ul>
        </Panel>
        <Panel title="Recent activity" className="lg:col-span-2">
          <ul className="space-y-2.5">
            {data.activity.map((a) => (
              <li key={a.id} className="flex flex-wrap items-baseline gap-2 text-sm">
                <span className="w-32 shrink-0 font-mono text-[11px] text-muted">{when(a.timestamp)}</span>
                <Badge>{a.actor}</Badge>
                <span className="capitalize">{words(a.action)}</span>
                <span className="text-xs text-muted">{a.target}</span>
              </li>
            ))}
          </ul>
        </Panel>
      </div>
    </>
  );
}
