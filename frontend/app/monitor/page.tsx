"use client";
import { BrainCircuit, Upload } from "lucide-react";
import Link from "next/link";
import { useRouter, useSearchParams } from "next/navigation";
import { Suspense, useEffect, useState } from "react";
import { PageTitle } from "@/components/shell";
import { Empty, ErrorState, Loading, Success } from "@/components/states";
import { SeverityBadge, SimBadge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { Input, Select } from "@/components/ui/input";
import { Sheet } from "@/components/ui/sheet";
import { api, useApi } from "@/lib/api";
import type { SecurityEvent } from "@/lib/types";
import { evt, inc, when, words, invHref } from "@/lib/utils";

const PAGE = 25;

function Monitor() {
  const params = useSearchParams();
  const router = useRouter();
  const [filters, setFilters] = useState({ q: "", severity: "", source: "", category: "", hours: "", flagged: "" });
  const [offset, setOffset] = useState(0);
  const [selected, setSelected] = useState<SecurityEvent | null>(null);
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState("");
  const [failure, setFailure] = useState("");

  useEffect(() => {
    setFilters((f) => ({ ...f, q: params.get("q") ?? "", flagged: params.get("flagged") ?? "" }));
    setOffset(0);
  }, [params]);

  const query = new URLSearchParams({ limit: String(PAGE), offset: String(offset) });
  Object.entries(filters).forEach(([k, v]) => v && query.set(k, v));
  const { data, error, loading, reload } = useApi<{ total: number; items: SecurityEvent[] }>(`/events?${query}`);
  const set = (key: keyof typeof filters) => (e: { target: { value: string } }) => { setFilters({ ...filters, [key]: e.target.value }); setOffset(0); };

  const act = async (work: () => Promise<void>) => {
    setBusy(true); setFailure(""); setNotice("");
    try { await work(); } catch (e) { setFailure((e as Error).message); } finally { setBusy(false); }
  };
  const investigate = (event: SecurityEvent) => act(async () => {
    const r = await api<{ investigation_id: number }>("/investigations", { method: "POST", body: { event_id: event.id } });
    router.push(invHref(r.investigation_id));
  });

  const options = (values: string[], all: string) => [<option key="" value="">{all}</option>, ...values.map((v) => <option key={v} value={v}>{v}</option>)];

  return (
    <>
      <PageTitle title="Threat Monitor" subtitle="Search, filter and inspect security events">
        <Button asChild variant="outline"><Link href="/sources"><Upload />Add logs</Link></Button>
      </PageTitle>
      {notice && <div className="mb-3"><Success message={notice} /></div>}
      {failure && <div className="mb-3"><ErrorState message={failure} /></div>}
      <Card className="p-4">
        <div className="mb-3 flex flex-wrap gap-2">
          <Input aria-label="Filter text" placeholder="Message, IP, user, host or EVT id" value={filters.q} onChange={set("q")} className="min-w-52 flex-1" />
          <Select aria-label="Severity" value={filters.severity} onChange={set("severity")}>{options(["critical", "high", "medium", "low"], "All severities")}</Select>
          <Select aria-label="Source" value={filters.source} onChange={set("source")}>{options(["auth", "vpn", "endpoint", "firewall", "dns", "cloud"], "All sources")}</Select>
          <Select aria-label="Category" value={filters.category} onChange={set("category")}>{options(["authentication", "privilege", "process", "network", "data", "dns"], "All categories")}</Select>
          <Select aria-label="Time range" value={filters.hours} onChange={set("hours")}>
            <option value="">Any time</option><option value="1">Last hour</option><option value="24">Last 24 hours</option><option value="168">Last 7 days</option>
          </Select>
          <Select aria-label="Detection state" value={filters.flagged} onChange={set("flagged")}>
            <option value="">All events</option><option value="true">Detections only</option><option value="false">Not flagged</option>
          </Select>
        </div>
        {error && <ErrorState message={error} retry={reload} />}
        {loading ? <Loading rows={8} /> : !data?.items.length ? <Empty title="No events match these filters" hint="Widen the filters, or import logs under Data Sources." /> : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-sm">
              <thead className="text-xs text-muted">
                <tr>{["Time", "Severity", "Event", "Source IP", "Destination", "User", "Host", "Origin"].map((h) => <th key={h} className="px-3 py-2 font-medium">{h}</th>)}</tr>
              </thead>
              <tbody>
                {data.items.map((e) => (
                  <tr key={e.id} onClick={() => setSelected(e)} className="cursor-pointer border-t border-line hover:bg-white/[0.04]">
                    <td className="whitespace-nowrap px-3 py-2.5 font-mono text-xs text-muted">{when(e.timestamp)}</td>
                    <td className="px-3"><SeverityBadge value={e.severity} /></td>
                    <td className="px-3">
                      <button className="text-left hover:text-cyan" onClick={() => setSelected(e)}>{words(e.event_type)}</button>
                      <div className="max-w-xs truncate text-xs text-muted">{e.message}</div>
                    </td>
                    <td className="px-3 font-mono text-xs">{e.src_ip ?? "—"}</td>
                    <td className="px-3 font-mono text-xs">{e.dst_ip ?? "—"}</td>
                    <td className="px-3">{e.username ?? "—"}</td>
                    <td className="px-3">{e.host ?? "—"}</td>
                    <td className="px-3"><SimBadge simulated={e.simulated} /></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
        <div className="mt-3 flex items-center justify-between text-xs text-muted">
          <span>{data ? `${data.total} events` : ""}</span>
          <div className="flex gap-2">
            <Button size="sm" variant="outline" disabled={!offset} onClick={() => setOffset(offset - PAGE)}>Previous</Button>
            <Button size="sm" variant="outline" disabled={!data || offset + PAGE >= data.total} onClick={() => setOffset(offset + PAGE)}>Next</Button>
          </div>
        </div>
      </Card>

      <Sheet open={!!selected} onClose={() => setSelected(null)} title={selected ? evt(selected.id) : ""}>
        {selected && (
          <div className="space-y-4 text-sm">
            <div className="flex gap-2"><SeverityBadge value={selected.severity} /><SimBadge simulated={selected.simulated} /></div>
            <p>{selected.message}</p>
            <dl className="grid grid-cols-[120px_1fr] gap-y-2">
              {([["Timestamp", when(selected.timestamp)], ["Event type", words(selected.event_type)], ["Source", selected.source], ["Category", selected.category], ["Source IP", selected.src_ip], ["Destination IP", selected.dst_ip], ["Username", selected.username], ["Host", selected.host], ["Process", selected.process], ["Domain", selected.domain], ["File hash", selected.file_hash], ["Bytes out", selected.bytes_out ? selected.bytes_out.toLocaleString() : null], ["ML anomaly", selected.anomaly_score.toFixed(2)], ["Incident", selected.incident_id ? inc(selected.incident_id) : null]] as const)
                .filter(([, v]) => v).map(([k, v]) => (<div key={k} className="contents"><dt className="text-muted">{k}</dt><dd className="break-all">{v}</dd></div>))}
            </dl>
            <div>
              <h3 className="mb-1 text-muted">Detection evidence</h3>
              {selected.detection_reasons.length ? <ul className="list-disc pl-4">{selected.detection_reasons.map((r) => <li key={r}>{r}</li>)}</ul> : <p>No detection rule fired.</p>}
            </div>
            {failure && <ErrorState message={failure} />}
            <Button className="w-full" onClick={() => investigate(selected)} disabled={busy}><BrainCircuit />Start investigation</Button>
          </div>
        )}
      </Sheet>
    </>
  );
}

export default function Page() {
  return <Suspense fallback={<Loading />}><Monitor /></Suspense>;
}
