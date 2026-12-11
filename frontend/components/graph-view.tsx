"use client";
import { Background, Controls, Handle, MiniMap, Position, ReactFlow, type Edge, type Node, type NodeProps } from "@xyflow/react";
import { Cpu, FileDigit, Globe, Monitor, Network, ShieldAlert, Target, User, Zap } from "lucide-react";
import { useEffect, useMemo, useState } from "react";
import type { GraphData } from "@/lib/types";
import { cn, evt, words } from "@/lib/utils";
import { Badge } from "./ui/badge";

const kinds: Record<string, [string, typeof User, string]> = {
  user: ["Users", User, "#4f8cff"], host: ["Devices", Monitor, "#4cc38a"], ip: ["IP addresses", Network, "#22d3ee"],
  process: ["Processes", Cpu, "#b38cff"], event: ["Events", Zap, "#f2894e"], indicator: ["Indicators", ShieldAlert, "#f0616d"],
  technique: ["Techniques", Target, "#f2b84b"], domain: ["Domains", Globe, "#7dd3fc"], hash: ["Hashes", FileDigit, "#94a3b8"],
};
type Item = GraphData["nodes"][number];
type FlowNode = Node<{ item: Item; dim: boolean; active: boolean }, "entity">;

function Entity({ data }: NodeProps<FlowNode>) {
  const [, Icon, color] = kinds[data.item.kind] ?? kinds.hash;
  const size = Math.min(54, 30 + data.item.degree * 2);
  return (
    <div className={cn("flex w-28 flex-col items-center transition-opacity", data.dim && "opacity-20")}>
      <div className="relative grid place-items-center rounded-full border-2" style={{ width: size, height: size, borderColor: color, background: `${color}22`, boxShadow: data.active ? `0 0 24px ${color}` : undefined }}>
        <Handle type="target" position={Position.Top} style={{ top: "50%", left: "50%" }} />
        <Handle type="source" position={Position.Top} style={{ top: "50%", left: "50%" }} />
        <Icon className="size-4" style={{ color }} />
      </div>
      <span className="mt-1 line-clamp-2 break-all text-center text-xs leading-tight text-ink">{data.item.label}</span>
    </div>
  );
}
const nodeTypes = { entity: Entity };

export function GraphView({ graph }: { graph: GraphData }) {
  const [selected, setSelected] = useState<string | null>(null);
  const [tab, setTab] = useState("all");
  useEffect(() => { setSelected((s) => (graph.nodes.some((n) => n.id === s) ? s : null)); }, [graph]);

  const neighbours = useMemo(() => {
    if (!selected) return null;
    const set = new Set([selected]);
    graph.edges.forEach((e) => { if (e.source === selected) set.add(e.target); if (e.target === selected) set.add(e.source); });
    return set;
  }, [graph, selected]);

  const nodes: FlowNode[] = graph.nodes.map((item) => ({ id: item.id, type: "entity", position: { x: item.x, y: item.y }, data: { item, dim: !!neighbours && !neighbours.has(item.id), active: item.id === selected }, ariaLabel: `${item.kind} ${item.label}` }));
  const edges: Edge[] = graph.edges.map((e) => {
    const on = e.source === selected || e.target === selected;
    return { id: e.id, source: e.source, target: e.target, type: "straight", label: on ? e.relation : undefined, labelStyle: { fill: "#e6edf7", fontSize: 10 }, labelBgStyle: { fill: "#162033" }, style: { stroke: on ? "#22d3ee" : "rgb(79 140 255 / 0.28)", strokeWidth: on ? 1.8 : 1, opacity: selected && !on ? 0.15 : 1 } };
  });
  const current = graph.nodes.find((n) => n.id === selected);
  const counts = graph.nodes.reduce<Record<string, number>>((acc, n) => ({ ...acc, [n.kind]: (acc[n.kind] ?? 0) + 1 }), {});

  return (
    <div className="grid overflow-hidden rounded-3xl border border-line bg-surface/70 lg:grid-cols-[1fr_340px]">
      <div className="h-[560px] lg:h-[calc(100vh-210px)] lg:min-h-[560px]">
        <ReactFlow key={graph.nodes.map((n) => n.id).join()} nodes={nodes} edges={edges} nodeTypes={nodeTypes} fitView minZoom={0.15} nodesConnectable={false} onNodesChange={() => {}} nodesDraggable={false} onNodeClick={(_, n) => setSelected(n.id)} onPaneClick={() => setSelected(null)}>
          <Background gap={28} color="rgb(148 163 184 / 0.18)" />
          <Controls showInteractive={false} />
          <MiniMap pannable zoomable bgColor="#080d18" maskColor="rgb(8 13 24 / 0.7)" nodeColor={(n) => (kinds[(n.data as FlowNode["data"]).item.kind] ?? kinds.hash)[2]} />
        </ReactFlow>
      </div>
      <aside className="overflow-y-auto border-t border-line bg-bg/60 p-4 lg:max-h-[calc(100vh-210px)] lg:min-h-[560px] lg:border-l lg:border-t-0">
        <h2 className="mb-3 font-medium">Node details</h2>
        {current ? (
          <div className="space-y-3 text-sm">
            <div className="flex gap-2"><Badge tone="info">{current.kind}</Badge><Badge tone={current.severity}>{current.severity}</Badge></div>
            <p className="break-all text-base font-medium">{current.label}</p>
            {Object.entries(current.details).filter(([, v]) => v && (!Array.isArray(v) || v.length)).map(([k, v]) => (
              <div key={k} className="rounded-2xl bg-white/[0.04] p-3"><p className="text-xs capitalize text-muted">{words(k)}</p>
                {Array.isArray(v) ? <ul className="list-disc pl-4 text-xs">{v.map((x) => <li key={String(x)}>{String(x)}</li>)}</ul>
                  : k === "url" ? <a className="break-all text-xs text-cyan" href={String(v)} target="_blank" rel="noreferrer">{String(v)}</a>
                  : <p className="break-all text-xs">{String(v)}</p>}
              </div>))}
            {current.events.length > 0 && <p className="text-xs text-muted">Events: {current.events.slice(0, 12).map(evt).join(", ")}{current.events.length > 12 && ` +${current.events.length - 12}`}</p>}
            <button className="text-xs text-cyan" onClick={() => setSelected(null)}>Clear selection</button>
          </div>
        ) : (
          <>
            <div className="mb-3 flex flex-wrap gap-1.5">
              {["all", ...Object.keys(counts)].map((k) => (
                <button key={k} onClick={() => setTab(k)} className={cn("rounded-full border px-2.5 py-1 text-xs", tab === k ? "border-cyan bg-cyan/15 text-cyan" : "border-line text-muted")}>
                  {k === "all" ? "All" : kinds[k]?.[0] ?? k} <span className="opacity-70">{k === "all" ? graph.nodes.length : counts[k]}</span>
                </button>))}
            </div>
            <ul className="space-y-1.5">
              {graph.nodes.filter((n) => tab === "all" || n.kind === tab).sort((a, b) => b.degree - a.degree).map((n) => (
                <li key={n.id}><button onClick={() => setSelected(n.id)} className="flex w-full items-center gap-2 rounded-xl border border-line p-2.5 text-left text-xs hover:border-cyan/50">
                  <span className="size-2 shrink-0 rounded-full" style={{ background: (kinds[n.kind] ?? kinds.hash)[2] }} /><span className="min-w-0 flex-1 truncate">{n.label}</span><span className="text-muted">{n.degree} links</span>
                </button></li>))}
            </ul>
          </>
        )}
      </aside>
    </div>
  );
}
