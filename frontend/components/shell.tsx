"use client";
import { motion } from "framer-motion";
import { Activity, BarChart3, BrainCircuit, Bot, Database, FileUp, LayoutGrid, Radar, Search, Share2, ShieldCheck, ShieldHalf } from "lucide-react";
import Link from "next/link";
import { usePathname, useRouter } from "next/navigation";
import { useState } from "react";
import { useApi, useLive } from "@/lib/api";
import type { Llm } from "@/lib/types";
import { cn } from "@/lib/utils";
import { Badge } from "./ui/badge";
import { Button } from "./ui/button";
import { Input } from "./ui/input";

const links = [
  ["/", "Command Center", LayoutGrid],
  ["/monitor", "Threat Monitor", Activity],
  ["/sources", "Data Sources", Database],
  ["/investigations", "AI Investigations", BrainCircuit],
  ["/intel", "Threat Intelligence", Radar],
  ["/graph", "Attack Graph", Share2],
  ["/response", "Response Center", ShieldCheck],
  ["/agents", "Agents", Bot],
  ["/analytics", "Analytics", BarChart3],
] as const;

export function Shell({ children }: { children: React.ReactNode }) {
  const path = usePathname();
  const router = useRouter();
  const { connected } = useLive();
  const { data: llm } = useApi<Llm>("/system");
  const [query, setQuery] = useState("");
  const { data: sources } = useApi<{ live: { enabled: boolean } }>("/sources");

  return (
    <div className="flex min-h-screen">
      <aside className="sticky top-0 hidden h-screen w-[76px] shrink-0 flex-col border-r border-line bg-bg/60 px-3 py-5 md:flex xl:w-60">
        <Link href="/" className="mb-8 flex items-center gap-3 px-2">
          <ShieldHalf className="size-7 shrink-0 text-cyan drop-shadow-[0_0_10px_rgb(34_211_238/0.7)]" />
          <span className="hidden xl:block">
            <span className="block text-lg font-semibold tracking-[0.2em]">CUSTOS</span>
            <span className="block text-[10px] text-muted">Autonomous Cybersecurity Intelligence</span>
          </span>
        </Link>
        <nav aria-label="Main" className="space-y-1.5">
          {links.map(([href, label, Icon]) => {
            const active = href === "/" ? path === "/" : path.startsWith(href);
            return (
              <Link key={href} href={href} title={label} aria-label={label} aria-current={active ? "page" : undefined}
                className={cn("flex h-11 items-center justify-center gap-3 rounded-full px-3 text-sm transition xl:justify-start", active ? "bg-cyan text-bg font-medium shadow-[0_0_24px_-8px_rgb(34_211_238/0.9)]" : "text-muted hover:bg-white/[0.06] hover:text-ink")}>
                <Icon className="size-[18px] shrink-0" />
                <span className="hidden xl:inline">{label}</span>
              </Link>
            );
          })}
        </nav>
      </aside>
      <div className="min-w-0 flex-1">
        <header className="sticky top-0 z-30 flex flex-wrap items-center gap-3 border-b border-line bg-bg/80 px-4 py-3 backdrop-blur-xl lg:px-6">
          <form className="relative min-w-40 flex-1 lg:max-w-sm" onSubmit={(e) => { e.preventDefault(); router.push(`/monitor?q=${encodeURIComponent(query)}`); }}>
            <Search className="pointer-events-none absolute left-3.5 top-2.5 size-4 text-muted" />
            <Input aria-label="Search events" placeholder="Search events, IPs, users…" value={query} onChange={(e) => setQuery(e.target.value)} className="w-full pl-10" />
          </form>
          <div className="ml-auto flex flex-wrap items-center gap-2">
            {sources && <Link href="/sources"><Badge tone={sources.live.enabled ? "ok" : "neutral"} className="normal-case">{sources.live.enabled ? "Monitoring this PC" : "Live monitoring off"}</Badge></Link>}
            {llm && <Badge tone={llm.reachable ? "info" : "high"} title={llm.detail} className="normal-case">{llm.provider === "mock" ? "Mock reasoning" : `${llm.provider}: ${llm.model}`}{!llm.reachable && " (offline)"}</Badge>}
            <Badge tone={connected ? "ok" : "neutral"}><span className={cn("size-1.5 rounded-full", connected ? "bg-ok" : "bg-muted")} />{connected ? "Live" : "Polling"}</Badge>
            <Button asChild><Link href="/sources"><FileUp />Add logs</Link></Button>
          </div>
          <nav aria-label="Sections" className="flex w-full gap-1 overflow-x-auto md:hidden">
            {links.map(([href, label]) => <Link key={href} href={href} className={cn("whitespace-nowrap rounded-full px-3 py-1 text-xs", path === href ? "bg-cyan text-bg" : "text-muted")}>{label}</Link>)}
          </nav>
        </header>
        <motion.main key={path} initial={{ opacity: 0, y: 8 }} animate={{ opacity: 1, y: 0 }} transition={{ duration: 0.25 }} className="mx-auto max-w-[1600px] p-4 lg:p-6">
          {children}
        </motion.main>
      </div>
    </div>
  );
}

export function PageTitle({ title, subtitle, children }: { title: string; subtitle: string; children?: React.ReactNode }) {
  return (
    <div className="mb-5 flex flex-wrap items-end justify-between gap-3">
      <div>
        <h1 className="text-2xl font-semibold tracking-tight">{title}</h1>
        <p className="mt-1 text-sm text-muted">{subtitle}</p>
      </div>
      <div className="flex flex-wrap items-center gap-2">{children}</div>
    </div>
  );
}
