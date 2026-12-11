import { clsx, type ClassValue } from "clsx";
import { twMerge } from "tailwind-merge";

export const cn = (...inputs: ClassValue[]) => twMerge(clsx(inputs));
export const evt = (id: number) => `EVT-${String(id).padStart(5, "0")}`;
export const inv = (id: number) => `INV-${String(id).padStart(4, "0")}`;
export const invHref = (id: number | string) => `/investigations/view?id=${id}`;
export const inc = (id: number) => `INC-${String(id).padStart(4, "0")}`;
export const words = (value: string) => value.replace(/[_.]/g, " ");
export const when = (iso?: string | null) =>
  iso ? new Date(iso).toLocaleString(undefined, { month: "short", day: "2-digit", hour: "2-digit", minute: "2-digit", second: "2-digit" }) : "—";
export const clock = (iso: string) => new Date(iso).toLocaleTimeString(undefined, { hour: "2-digit", minute: "2-digit" });
export const ms = (value?: number | null) => (value == null ? "—" : value < 1000 ? `${value.toFixed(value < 10 ? 1 : 0)} ms` : `${(value / 1000).toFixed(1)} s`);
export const pct = (value?: number | null) => (value == null ? "—" : `${(value * 100).toFixed(1)}%`);
export const severityColor: Record<string, string> = { critical: "#f0616d", high: "#f2894e", medium: "#f2b84b", low: "#4f8cff" };
