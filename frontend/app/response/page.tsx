"use client";
import { useState } from "react";
import { ActionList } from "@/components/actions";
import { PageTitle } from "@/components/shell";
import { Empty, ErrorState, Loading } from "@/components/states";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Panel } from "@/components/ui/card";
import { useApi } from "@/lib/api";
import type { Action, Audit } from "@/lib/types";
import { when, words } from "@/lib/utils";

export default function ResponseCenter() {
  const [filter, setFilter] = useState("pending");
  const actions = useApi<Action[]>("/responses");
  const audit = useApi<Audit[]>("/audit?limit=200");
  const shown = actions.data?.filter((a) => !filter || a.status === filter) ?? [];

  return (
    <>
      <PageTitle title="Response Center" subtitle="Review proposed containment. Approved actions come with the exact steps to apply them.">
        {[["pending", "Pending"], ["executed", "Approved"], ["rejected", "Rejected"], ["", "All"]].map(([value, label]) => (
          <Button key={label} size="sm" variant={filter === value ? "default" : "outline"} onClick={() => setFilter(value)}>
            {label} ({actions.data?.filter((a) => !value || a.status === value).length ?? 0})
          </Button>
        ))}
      </PageTitle>
      <div className="grid gap-4 xl:grid-cols-[1fr_420px]">
        <Panel title="Recommended actions">
          {actions.error && <ErrorState message={actions.error} retry={actions.reload} />}
          {actions.loading ? <Loading /> : (
            <>
              <ActionList actions={shown} showLink onChange={() => { actions.reload(); audit.reload(); }} />
              {!shown.length && <Empty title="No actions in this view" hint="Recommendations appear here when an investigation finishes." />}
            </>
          )}
        </Panel>
        <Panel title="Audit log" action={<Button asChild size="sm" variant="outline"><a href="/api/analytics/export/audit.csv">Export CSV</a></Button>}>
          {audit.error && <ErrorState message={audit.error} retry={audit.reload} />}
          {audit.loading ? <Loading /> : (
            <ul className="max-h-[70vh] space-y-3 overflow-y-auto pr-1">
              {audit.data?.map((a) => (
                <li key={a.id} className="border-b border-line pb-2 text-xs">
                  <div className="flex items-center gap-2"><Badge className="normal-case">{a.actor}</Badge><span className="capitalize">{words(a.action)}</span><span className="ml-auto font-mono text-muted">{a.target}</span></div>
                  {a.details && <p className="mt-1 text-muted">{a.details}</p>}
                  <p className="text-[10px] text-muted">{when(a.timestamp)}</p>
                </li>
              ))}
            </ul>
          )}
        </Panel>
      </div>
    </>
  );
}
