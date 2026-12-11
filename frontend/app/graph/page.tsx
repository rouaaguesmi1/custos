"use client";
import { useRouter, useSearchParams } from "next/navigation";
import { Suspense } from "react";
import { GraphView } from "@/components/graph-view";
import { PageTitle } from "@/components/shell";
import { Empty, ErrorState, Loading } from "@/components/states";
import { Select } from "@/components/ui/input";
import { useApi } from "@/lib/api";
import type { GraphData, Incident } from "@/lib/types";
import { inc } from "@/lib/utils";

function AttackGraph() {
  const router = useRouter();
  const choice = useSearchParams().get("incident") ?? "";
  const incidents = useApi<Incident[]>("/incidents");
  const id = choice === "all" ? "" : choice || String(incidents.data?.[0]?.id ?? "");
  const graph = useApi<GraphData>(incidents.data ? `/graph${id ? `?incident_id=${id}` : ""}` : null);

  return (
    <>
      <PageTitle title="Attack Graph" subtitle="Users, devices, addresses, processes, events, indicators and techniques">
        <Select aria-label="Incident" value={choice === "all" ? "all" : id} onChange={(e) => router.replace(`/graph?incident=${e.target.value}`)}>
          <option value="all">All incidents</option>
          {incidents.data?.map((i) => <option key={i.id} value={i.id}>{inc(i.id)} · {i.title}</option>)}
        </Select>
      </PageTitle>
      {(incidents.error || graph.error) && <ErrorState message={(incidents.error || graph.error)!} retry={() => { incidents.reload(); graph.reload(); }} />}
      {graph.data ? (graph.data.nodes.length ? <GraphView graph={graph.data} /> : <Empty title="Nothing to graph yet" />) : !incidents.error && !graph.error && <Loading />}
    </>
  );
}

export default function Page() {
  return <Suspense fallback={<Loading />}><AttackGraph /></Suspense>;
}
