export type Severity = "low" | "medium" | "high" | "critical";
export type SecurityEvent = {
  id: number; timestamp: string; source: string; category: string; event_type: string; severity: Severity;
  src_ip: string | null; dst_ip: string | null; username: string | null; host: string | null; process: string | null;
  domain: string | null; file_hash: string | null; bytes_out: number; message: string; simulated: boolean;
  flagged: boolean; anomaly_score: number; detection_reasons: string[]; incident_id: number | null;
};
export type Incident = { id: number; title: string; severity: Severity; status: string; entity: string; risk_score: number | null; last_seen: string; first_seen: string; event_count: number; investigation_id: number | null };
export type InvestigationBrief = { id: number; incident_id: number | null; anchor_event_id: number; status: string; verdict: string | null; risk_score: number | null; summary: string; title: string; llm_provider: string; llm_model: string; started_at: string; completed_at: string | null };
export type Execution = { id: number; agent: string; task: string; status: string; attempt: number; findings: string[]; summary: string; confidence: number | null; evidence_refs: string[]; reasoning_source: string; error: string | null; duration_ms: number | null };
export type Evidence = { id: number; ref: string; kind: string; status: string; description: string; event_ids: number[]; agent: string };
export type Action = { id: number; investigation_id: number; action_type: string; target: string; title: string; justification: string; expected_impact: string; operational_risk: string; risk_level: string; evidence_refs: string[]; status: string; decided_by: string | null; decision_note: string; outcome: string; created_at: string; decided_at: string | null };
export type Technique = { id: string; name: string; tactic: string; url: string; status: string; basis: string };
export type Investigation = InvestigationBrief & {
  result: {
    hypotheses?: string[] | null; missing?: string[] | null; techniques?: Technique[] | null; errors?: string[] | null;
    timeline?: { start: string; label: string; severity: Severity; event_ids: number[] }[] | null;
    risk?: { score: number; likelihood: number; impact: number; severity: Severity; factors: { dimension: string; label: string; points: number }[]; uncertainty: string } | null;
  };
  report_markdown: string; executions: Execution[]; evidence: Evidence[]; actions: Action[]; events: SecurityEvent[];
  feedback: { id: number; analyst: string; verdict: string; comment: string; created_at: string }[];
  history: { id: number; status: string; started_at: string }[];
};
export type Audit = { id: number; timestamp: string; actor: string; action: string; target: string; details: string };
export type Llm = { provider: string; model: string; reachable: boolean; detail: string };
export type AgentStat = { name: string; task: string; status: string; completed: number; failed: number; llm_runs: number; fallbacks: number; avg_duration_ms: number | null; recent: { investigation_id: number; status: string; summary: string; at: string }[] };
export type Trend = { day: string; events: number; detections: number; low: number; medium: number; high: number; critical: number };
export type GraphData = { nodes: { id: string; kind: string; label: string; severity: Severity; details: Record<string, unknown>; events: number[]; degree: number; x: number; y: number }[]; edges: { id: string; source: string; target: string; relation: string }[] };
