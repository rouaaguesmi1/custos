"use client";
import { FileUp, FlaskConical, MonitorDot, Power, RotateCcw, ShieldAlert } from "lucide-react";
import Link from "next/link";
import { useRouter } from "next/navigation";
import { useRef, useState } from "react";
import { PageTitle } from "@/components/shell";
import { ErrorState, Loading, Success } from "@/components/states";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, Panel } from "@/components/ui/card";
import { api, uploadFile, useApi } from "@/lib/api";
import { cn, inc, invHref, when } from "@/lib/utils";

type Channel = { name: string; status: string; detail: string; collected: number; last_read: string | null };
type Sources = {
  events: { total: number; sample: number; real: number };
  live: { supported: boolean; enabled: boolean; admin: boolean; interval_seconds: number; channels: Channel[] };
};
type UploadResult = { file: string; format: string; recognised: number; ignored: number; ingested: number; duplicates: number; new_incidents: number[] };
type Line = { file: string; ok: boolean; text: string; incidents?: number[] };

const channelLabel: Record<string, string> = {
  Security: "Sign-ins, new accounts, admin group changes",
  System: "New services, cleared logs",
  "Microsoft-Windows-PowerShell/Operational": "Suspicious PowerShell",
  "Microsoft-Windows-Windows Defender/Operational": "Antivirus detections",
};
const statusTone: Record<string, string> = { collecting: "ok", needs_admin: "medium", error: "critical", idle: "neutral" };

export default function SourcesPage() {
  const router = useRouter();
  const { data, error, loading, reload } = useApi<Sources>("/sources");
  const [dragging, setDragging] = useState(false);
  const [busy, setBusy] = useState("");
  const [lines, setLines] = useState<Line[]>([]);
  const [message, setMessage] = useState<{ ok: boolean; text: string } | null>(null);
  const input = useRef<HTMLInputElement>(null);

  const importFiles = async (files: FileList | File[]) => {
    const list = Array.from(files);
    if (!list.length) return;
    setBusy("upload");
    setMessage(null);
    for (const file of list) {
      setLines((l) => [{ file: file.name, ok: true, text: "Reading…" }, ...l.filter((x) => x.file !== file.name)]);
      try {
        const r = await uploadFile<UploadResult>(file);
        const parts = [`${r.ingested} new events`, r.duplicates && `${r.duplicates} already imported`, r.ignored && `${r.ignored} lines ignored`].filter(Boolean).join(", ");
        setLines((l) => l.map((x) => (x.file === file.name ? { file: file.name, ok: true, text: `${r.format}: ${parts}`, incidents: r.new_incidents } : x)));
      } catch (e) {
        setLines((l) => l.map((x) => (x.file === file.name ? { file: file.name, ok: false, text: (e as Error).message } : x)));
      }
    }
    setBusy("");
    reload();
  };

  const run = (key: string, work: () => Promise<string | void>) => async () => {
    setBusy(key);
    setMessage(null);
    try {
      const text = await work();
      if (text) setMessage({ ok: true, text });
    } catch (e) {
      setMessage({ ok: false, text: (e as Error).message });
    } finally {
      setBusy("");
      reload();
    }
  };

  const toggleLive = run("live", async () => {
    await api(data?.live.enabled ? "/sources/live/stop" : "/sources/live/start", { method: "POST" });
    return data?.live.enabled ? "Live monitoring stopped." : "Live monitoring started. The first read covers the last 24 hours.";
  });
  const sample = run("sample", async () => {
    const r = await api<{ ingested: number; new_incidents: number[] }>("/sources/sample", { method: "POST" });
    return `Loaded ${r.ingested} sample events and ${r.new_incidents.length} sample incidents.`;
  });
  const attack = run("attack", async () => {
    const r = await api<{ investigation_id: number }>("/demo/run", { method: "POST" });
    router.push(invHref(r.investigation_id));
  });
  const reset = run("reset", async () => {
    if (!window.confirm("Erase all events, incidents, investigations and decisions? This cannot be undone.")) return;
    await api("/sources/reset", { method: "POST" });
    setLines([]);
    return "Workspace erased.";
  });

  if (loading) return <Loading rows={6} />;
  if (!data) return <ErrorState message={error ?? "Could not load data sources"} retry={reload} />;
  const live = data.live;

  return (
    <>
      <PageTitle title="Data Sources" subtitle="Bring in logs from this computer or from files, and CUSTOS analyses them automatically">
        <Badge tone="neutral" className="normal-case">{data.events.real.toLocaleString()} events from your logs</Badge>
        {data.events.sample > 0 && <Badge tone="info" className="normal-case">{data.events.sample.toLocaleString()} sample events</Badge>}
      </PageTitle>
      {message && <div className="mb-4">{message.ok ? <Success message={message.text} /> : <ErrorState message={message.text} />}</div>}

      <div className="grid gap-4 xl:grid-cols-2">
        <Panel title="Live monitoring of this computer" hint={`Reads Windows event logs every ${live.interval_seconds} seconds`}
          action={live.supported && (
            <Button variant={live.enabled ? "danger" : "default"} onClick={toggleLive} disabled={!!busy}>
              <Power />{live.enabled ? "Stop" : "Start live monitoring"}
            </Button>
          )}>
          {!live.supported ? (
            <p className="text-sm text-muted">Live monitoring reads Windows event logs and is available when CUSTOS runs on Windows. Import log files instead.</p>
          ) : (
            <>
              {!live.admin && (
                <p className="mb-3 flex items-start gap-2 rounded-2xl border border-warn/30 bg-warn/10 p-3 text-xs text-warn">
                  <ShieldAlert className="mt-0.5 size-4 shrink-0" />
                  Sign-in activity is in the Windows Security log, which needs administrator rights. Right-click CUSTOS and choose “Run as administrator” to include it. The other logs work without it.
                </p>
              )}
              <ul className="divide-y divide-line">
                {live.channels.map((c) => (
                  <li key={c.name} className="flex flex-wrap items-center gap-3 py-2.5">
                    <MonitorDot className={cn("size-4", c.status === "collecting" ? "text-ok" : "text-muted")} />
                    <div className="min-w-0 flex-1">
                      <p className="text-sm">{channelLabel[c.name] ?? c.name}</p>
                      <p className="truncate text-xs text-muted">{c.detail || c.name}{c.last_read && ` · last read ${when(c.last_read)}`}</p>
                    </div>
                    <span className="font-mono text-xs text-muted">{c.collected.toLocaleString()} new</span>
                    <Badge tone={statusTone[c.status] ?? "neutral"}>{c.status === "needs_admin" ? "needs admin" : c.status}</Badge>
                  </li>
                ))}
              </ul>
            </>
          )}
        </Panel>

        <Panel title="Import log files" hint="Drop one or more files; duplicates are skipped automatically">
          <div
            role="button"
            tabIndex={0}
            aria-label="Drop log files here or press to choose files"
            onClick={() => input.current?.click()}
            onKeyDown={(e) => (e.key === "Enter" || e.key === " ") && input.current?.click()}
            onDragOver={(e) => { e.preventDefault(); setDragging(true); }}
            onDragLeave={() => setDragging(false)}
            onDrop={(e) => { e.preventDefault(); setDragging(false); importFiles(e.dataTransfer.files); }}
            className={cn("flex cursor-pointer flex-col items-center justify-center gap-2 rounded-2xl border-2 border-dashed px-4 py-10 text-center transition",
              dragging ? "border-cyan bg-cyan/10" : "border-line hover:border-cyan/50 hover:bg-white/[0.03]")}
          >
            <FileUp className="size-8 text-cyan" />
            <p className="text-sm font-medium">{busy === "upload" ? "Importing…" : "Drop log files here, or click to choose"}</p>
            <p className="max-w-md text-xs text-muted">Windows event logs (.evtx), Linux auth.log / secure, CSV with a header row, JSON or JSON Lines</p>
            <input ref={input} type="file" multiple hidden onChange={(e) => { if (e.target.files) importFiles(e.target.files); e.target.value = ""; }} />
          </div>
          {lines.length > 0 && (
            <ul className="mt-3 space-y-1.5">
              {lines.map((l) => (
                <li key={l.file} className={cn("rounded-xl px-3 py-2 text-xs", l.ok ? "bg-white/[0.04]" : "bg-crit/10 text-crit")}>
                  <span className="font-medium">{l.file}</span> — {l.text}
                  {!!l.incidents?.length && <> · new incidents {l.incidents.map((id) => <Link key={id} href="/investigations" className="ml-1 text-cyan hover:underline">{inc(id)}</Link>)}</>}
                </li>
              ))}
            </ul>
          )}
        </Panel>
      </div>

      <Card className="mt-4 flex flex-wrap items-center gap-3 p-5">
        <div className="min-w-60 flex-1">
          <h2 className="text-[15px] font-medium">Test and sample data</h2>
          <p className="mt-0.5 text-xs text-muted">Synthetic data is labelled “sample” everywhere so it never mixes silently with your logs.</p>
        </div>
        <Button variant="outline" onClick={sample} disabled={!!busy || data.events.sample > 0}><FlaskConical />Load 7 days of sample data</Button>
        <Button variant="outline" onClick={attack} disabled={!!busy}><FlaskConical />Simulate an attack and investigate</Button>
        <Button variant="danger" onClick={reset} disabled={!!busy}><RotateCcw />Erase all data</Button>
      </Card>
    </>
  );
}
