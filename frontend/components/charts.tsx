"use client";
import { Area, AreaChart, Bar, BarChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import type { Trend } from "@/lib/types";
import { severityColor } from "@/lib/utils";

export const tooltipStyle = { background: "#162033", border: "1px solid rgb(148 163 184 / 0.2)", borderRadius: 12, fontSize: 12, color: "#e6edf7" };
export const axis = { stroke: "#8493ab", fontSize: 11, tickLine: false, axisLine: false } as const;
const day = (value: string) => value.slice(5);

export function DetectionTrend({ data }: { data: Trend[] }) {
  return (
    <ResponsiveContainer width="100%" height={230}>
      <AreaChart data={data} margin={{ left: -24, right: 8, top: 8 }}>
        <defs>
          <linearGradient id="detections" x1="0" y1="0" x2="0" y2="1">
            <stop offset="0%" stopColor="#22d3ee" stopOpacity={0.45} />
            <stop offset="100%" stopColor="#22d3ee" stopOpacity={0} />
          </linearGradient>
        </defs>
        <CartesianGrid stroke="rgb(148 163 184 / 0.1)" vertical={false} />
        <XAxis dataKey="day" tickFormatter={day} {...axis} />
        <YAxis allowDecimals={false} {...axis} />
        <Tooltip contentStyle={tooltipStyle} />
        <Area type="monotone" dataKey="detections" stroke="#22d3ee" strokeWidth={2} fill="url(#detections)" dot={{ r: 3, fill: "#22d3ee" }} />
      </AreaChart>
    </ResponsiveContainer>
  );
}

export function SeverityTrend({ data }: { data: Trend[] }) {
  return (
    <ResponsiveContainer width="100%" height={240}>
      <BarChart data={data} margin={{ left: -24, right: 8, top: 8 }}>
        <CartesianGrid stroke="rgb(148 163 184 / 0.1)" vertical={false} />
        <XAxis dataKey="day" tickFormatter={day} {...axis} />
        <YAxis allowDecimals={false} {...axis} />
        <Tooltip contentStyle={tooltipStyle} cursor={{ fill: "rgb(255 255 255 / 0.04)" }} />
        {(["low", "medium", "high", "critical"] as const).map((s) => <Bar key={s} dataKey={s} stackId="s" fill={severityColor[s]} maxBarSize={34} />)}
      </BarChart>
    </ResponsiveContainer>
  );
}

export function Gauge({ value, label }: { value: number; label: string }) {
  const color = value >= 80 ? "#4cc38a" : value >= 55 ? "#22d3ee" : value >= 30 ? "#f2b84b" : "#f0616d";
  const length = Math.PI * 80;
  return (
    <svg viewBox="0 0 200 118" className="mx-auto w-full max-w-60" role="img" aria-label={`${label}: ${value} out of 100`}>
      <path d="M20 100 A80 80 0 0 1 180 100" fill="none" stroke="rgb(148 163 184 / 0.15)" strokeWidth="14" strokeLinecap="round" />
      {value > 0 && <path d="M20 100 A80 80 0 0 1 180 100" fill="none" stroke={color} strokeWidth="14" strokeLinecap="round" strokeDasharray={`${(value / 100) * length} ${length}`} />}
      <text x="100" y="88" textAnchor="middle" fill="#e6edf7" fontSize="36" fontWeight="600">{value}</text>
      <text x="100" y="112" textAnchor="middle" fill={color} fontSize="13">{label}</text>
    </svg>
  );
}
