"use client";
import { useState } from "react";
import { GraphView } from "@/components/graph-view";
import { PageTitle } from "@/components/shell";
import { Empty, ErrorState, Loading } from "@/components/states";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { Input, Select } from "@/components/ui/input";
import { useApi } from "@/lib/api";
import type { GraphData } from "@/lib/types";
import { when } from "@/lib/utils";

type Indicator = { id: number; type: string; value: string; name: string; description: string; confidence: number; source: string; reference: string; demo: boolean; first_seen: string; updated_at: string; sightings: number; technique_links: { id: string; url: string }[] };

export default function Intel() {
  const [q, setQ] = useState("");
  const [type, setType] = useState("");
  const [view, setView] = useState<"list" | "graph">("list");
  const list = useApi<Indicator[]>(`/intel?q=${encodeURIComponent(q)}&type=${type}`);
  const graph = useApi<GraphData>(view === "graph" ? "/intel/graph" : null);

  return (
    <>
      <PageTitle title="Threat Intelligence" subtitle="Local knowledge base and MITRE ATT&CK references. Sample indicators are fictional.">
        <Button variant={view === "list" ? "default" : "outline"} onClick={() => setView("list")}>Knowledge base</Button>
        <Button variant={view === "graph" ? "default" : "outline"} onClick={() => setView("graph")}>Relationships</Button>
      </PageTitle>
      {view === "graph" ? (
        graph.error ? <ErrorState message={graph.error} retry={graph.reload} /> : graph.data ? <GraphView graph={graph.data} /> : <Loading />
      ) : (
        <>
          <div className="mb-4 flex flex-wrap gap-2">
            <Input aria-label="Search intelligence" placeholder="Search IP, domain, hash, technique…" value={q} onChange={(e) => setQ(e.target.value)} className="min-w-60 flex-1" />
            <Select aria-label="Indicator type" value={type} onChange={(e) => setType(e.target.value)}>
              <option value="">All types</option><option value="ip">IP addresses</option><option value="domain">Domains</option><option value="hash">Hashes</option><option value="technique">ATT&CK techniques</option>
            </Select>
          </div>
          {list.error && <ErrorState message={list.error} retry={list.reload} />}
          {list.loading ? <Loading /> : !list.data?.length ? <Empty title="No indicator matches your search" /> : (
            <div className="grid gap-3 md:grid-cols-2 2xl:grid-cols-3">
              {list.data.map((i) => (
                <Card key={i.id} className="p-4">
                  <div className="flex items-center gap-2">
                    <Badge tone="info" className="uppercase">{i.type}</Badge>
                    <Badge tone={i.demo ? "medium" : "ok"}>{i.demo ? "Sample indicator" : "ATT&CK reference"}</Badge>
                    <span className="ml-auto text-xs text-muted">{i.sightings} sightings</span>
                  </div>
                  <p className="mt-3 break-all font-mono text-sm">{i.value}</p>
                  <p className="text-sm font-medium">{i.name}</p>
                  <p className="mt-1 text-xs text-muted">{i.description}</p>
                  <div className="mt-2 flex flex-wrap gap-1">{i.technique_links.map((t) => <a key={t.id} href={t.url} target="_blank" rel="noreferrer" className="rounded-full border border-warn/30 bg-warn/10 px-2 py-0.5 font-mono text-[11px] text-warn">{t.id}</a>)}</div>
                  <p className="mt-3 border-t border-line pt-2 text-[11px] text-muted">
                    Source: {i.source}<br />
                    Reference: {i.reference.startsWith("https://") ? <a className="text-cyan" href={i.reference} target="_blank" rel="noreferrer">{i.reference}</a> : i.reference}<br />
                    Confidence {Math.round(i.confidence * 100)}% · Added {when(i.first_seen)} · Updated {when(i.updated_at)}
                  </p>
                </Card>
              ))}
            </div>
          )}
        </>
      )}
    </>
  );
}
