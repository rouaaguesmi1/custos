"use client";
import { Download } from "lucide-react";
import { Bar, BarChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { axis, SeverityTrend, tooltipStyle } from "@/components/charts";
import { PageTitle } from "@/components/shell";
import { Empty, ErrorState, Loading } from "@/components/states";
import { Button } from "@/components/ui/button";
import { Card, Panel } from "@/components/ui/card";
import { useApi } from "@/lib/api";
import type { AgentStat, Trend } from "@/lib/types";
import { ms, pct, words } from "@/lib/utils";

type Analytics = {
  detection: { labelled_events: number; tp: number; fp: number; fn: number; tn: number; precision: number | null; recall: number | null; false_positive_rate: number | null };
  trend: Trend[]; investigations: { total: number; avg_seconds: number | null; durations: { id: string; seconds: number }[] };
  agents: AgentStat[]; responses: Record<string, number>; feedback: Record<string, number>;
};

export default function AnalyticsPage() {
  const { data, error, loading, reload } = useApi<Analytics>("/analytics");
  if (loading) return <Loading rows={6} />;
  if (!data) return <ErrorState message={error ?? "No data"} retry={reload} />;
  const d = data.detection;
  const counts = (record: Record<string, number>) => Object.entries(record).map(([k, v]) => ({ name: words(k), value: v }));
  const Bars = ({ rows, color, unit }: { rows: { name: string; value: number }[]; color: string; unit?: string }) => (
    <ResponsiveContainer width="100%" height={220}>
      <BarChart data={rows} margin={{ left: -20, right: 8 }}>
        <XAxis dataKey="name" {...axis} /><YAxis {...axis} unit={unit} />
        <Tooltip contentStyle={tooltipStyle} cursor={{ fill: "rgb(255 255 255 / 0.04)" }} />
        <Bar dataKey="value" fill={color} radius={[8, 8, 0, 0]} maxBarSize={40} />
      </BarChart>
    </ResponsiveContainer>
  );

  return (
    <>
      <PageTitle title="Analytics" subtitle="Detection quality is measured on labelled sample data only; real logs carry no labels">
        {[["analytics.json", "Analytics JSON"], ["incidents.csv", "Incidents CSV"], ["responses.csv", "Responses CSV"], ["audit.csv", "Audit CSV"]].map(([file, label]) => (
          <Button key={file} asChild size="sm" variant="outline"><a href={`/api/analytics/export/${file}`}><Download />{label}</a></Button>
        ))}
      </PageTitle>
      <div className="grid grid-cols-2 gap-4 xl:grid-cols-4">
        {[["Detection precision", pct(d.precision), `${d.tp} true / ${d.fp} false positives`], ["Detection recall", pct(d.recall), `${d.fn} missed of ${d.tp + d.fn}`], ["False-positive rate", pct(d.false_positive_rate), `${d.labelled_events} labelled events`], ["Avg investigation time", data.investigations.avg_seconds == null ? "—" : `${data.investigations.avg_seconds}s`, `${data.investigations.total} investigations`]].map(([label, value, note]) => (
          <Card key={label} className="p-5"><p className="text-sm text-muted">{label}</p><p className="mt-2 text-3xl font-semibold">{value}</p><p className="mt-1 text-xs text-muted">{note}</p></Card>
        ))}
      </div>
      <div className="mt-4 grid gap-4 lg:grid-cols-2">
        <Panel title="Detection severity trend" hint="Flagged events per day"><SeverityTrend data={data.trend} /></Panel>
        <Panel title="Investigation completion time" hint="Seconds">
          {data.investigations.durations.length ? <Bars rows={data.investigations.durations.map((x) => ({ name: x.id.slice(4), value: x.seconds }))} color="#22d3ee" /> : <Empty title="No completed investigations" />}
        </Panel>
        <Panel title="Response statistics"><Bars rows={counts(data.responses)} color="#4f8cff" /></Panel>
        <Panel title="Analyst feedback"><Bars rows={counts(data.feedback)} color="#4cc38a" /></Panel>
        <Panel title="Agent performance" className="lg:col-span-2">
          <div className="overflow-x-auto">
            <table className="w-full text-left text-sm">
              <thead className="text-xs text-muted"><tr>{["Agent", "Completed", "Failed", "Average", "LLM", "Fallbacks"].map((h) => <th key={h} className="p-2 font-medium">{h}</th>)}</tr></thead>
              <tbody>{data.agents.map((a) => <tr key={a.name} className="border-t border-line"><td className="p-2">{a.name}</td><td className="p-2">{a.completed}</td><td className="p-2">{a.failed}</td><td className="p-2">{ms(a.avg_duration_ms)}</td><td className="p-2">{a.llm_runs}</td><td className="p-2">{a.fallbacks}</td></tr>)}</tbody>
            </table>
          </div>
        </Panel>
      </div>
    </>
  );
}
