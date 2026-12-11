"use client";
import { useRouter } from "next/navigation";
import Link from "next/link";
import { useState } from "react";
import { PageTitle } from "@/components/shell";
import { Empty, ErrorState, Loading } from "@/components/states";
import { SeverityBadge, StatusBadge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Panel } from "@/components/ui/card";
import { api, useApi } from "@/lib/api";
import type { Incident, InvestigationBrief } from "@/lib/types";
import { inc, inv, when, invHref } from "@/lib/utils";

export default function Investigations() {
  const router = useRouter();
  const incidents = useApi<Incident[]>("/incidents");
  const list = useApi<InvestigationBrief[]>("/investigations");
  const [busy, setBusy] = useState<number | null>(null);
  const [failure, setFailure] = useState("");

  const start = async (id: number) => {
    setBusy(id); setFailure("");
    try {
      const r = await api<{ investigation_id: number }>("/investigations", { method: "POST", body: { incident_id: id } });
      router.push(invHref(r.investigation_id));
    } catch (e) { setFailure((e as Error).message); } finally { setBusy(null); }
  };

  return (
    <>
      <PageTitle title="AI Investigations" subtitle="Six specialised agents, one shared evidence record" />
      {failure && <div className="mb-3"><ErrorState message={failure} /></div>}
      <div className="grid gap-4 lg:grid-cols-2">
        <Panel title="Incidents" hint="Created by the detection engine">
          {incidents.error && <ErrorState message={incidents.error} retry={incidents.reload} />}
          {incidents.loading ? <Loading /> : !incidents.data?.length ? <Empty title="No incidents yet" /> : (
            <ul className="space-y-2">
              {incidents.data.map((i) => (
                <li key={i.id} className="flex flex-wrap items-center gap-3 rounded-2xl border border-line p-3">
                  <div className="min-w-0 flex-1">
                    <p className="truncate text-sm">{i.title}</p>
                    <p className="text-xs text-muted">{inc(i.id)} · {i.event_count} events · {when(i.last_seen)}</p>
                  </div>
                  <SeverityBadge value={i.severity} /><StatusBadge value={i.status} />
                  {i.investigation_id && <Button asChild size="sm" variant="outline"><Link href={invHref(i.investigation_id)}>Open</Link></Button>}
                  <Button size="sm" onClick={() => start(i.id)} disabled={busy === i.id || ["investigating", "awaiting_approval"].includes(i.status)}>{i.investigation_id ? "Re-run" : "Investigate"}</Button>
                </li>
              ))}
            </ul>
          )}
        </Panel>
        <Panel title="Investigation history">
          {list.error && <ErrorState message={list.error} retry={list.reload} />}
          {list.loading ? <Loading /> : !list.data?.length ? <Empty title="No investigations yet" hint="Import logs under Data Sources, then investigate an incident." /> : (
            <ul className="space-y-2">
              {list.data.map((i) => (
                <li key={i.id}>
                  <Link href={invHref(i.id)} className="block rounded-2xl border border-line p-3 hover:border-cyan/50">
                    <div className="flex items-center gap-2">
                      <span className="font-mono text-xs text-cyan">{inv(i.id)}</span>
                      <span className="min-w-0 flex-1 truncate text-sm">{i.title}</span>
                      <StatusBadge value={i.status} />
                    </div>
                    <p className="mt-1 text-xs text-muted">{when(i.started_at)} · risk {i.risk_score ?? "—"} · {i.llm_provider}</p>
                  </Link>
                </li>
              ))}
            </ul>
          )}
        </Panel>
      </div>
    </>
  );
}
