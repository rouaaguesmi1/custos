"use client";
import { createContext, useCallback, useContext, useEffect, useRef, useState } from "react";

export async function api<T>(path: string, init?: { method?: string; body?: unknown }): Promise<T> {
  const response = await fetch(`/api${path}`, {
    method: init?.method ?? "GET",
    headers: init?.body ? { "Content-Type": "application/json" } : undefined,
    body: init?.body ? JSON.stringify(init.body) : undefined,
    cache: "no-store",
  });
  if (!response.ok) {
    const data = await response.json().catch(() => null);
    const detail = Array.isArray(data?.detail) ? data.detail.map((d: { msg: string }) => d.msg).join("; ") : data?.detail;
    throw new Error(detail || `Request failed (${response.status}). Check that the backend is running on port 8000.`);
  }
  return response.json();
}

async function failure(response: Response): Promise<Error> {
  const data = await response.json().catch(() => null);
  const detail = Array.isArray(data?.detail) ? data.detail.map((d: { msg: string }) => d.msg).join("; ") : data?.detail;
  return new Error(detail || `Request failed (${response.status}).`);
}

/** Send a file's raw bytes; the backend detects the format from the name and content. */
export async function uploadFile<T>(file: File): Promise<T> {
  const response = await fetch(`/api/sources/upload?name=${encodeURIComponent(file.name)}`, { method: "POST", body: file, headers: { "Content-Type": "application/octet-stream" } });
  if (!response.ok) throw await failure(response);
  return response.json();
}

/** Same origin as the page when served by the desktop app; the dev server on :3000 needs the backend's port. */
function socketUrl(): string {
  if (process.env.NEXT_PUBLIC_WS_URL) return process.env.NEXT_PUBLIC_WS_URL;
  const { protocol, host, port } = window.location;
  return port === "3000" ? "ws://127.0.0.1:8000/ws" : `${protocol === "https:" ? "wss" : "ws"}://${host}/ws`;
}

const Live = createContext({ tick: 0, connected: false });
export const useLive = () => useContext(Live);

export function LiveProvider({ children }: { children: React.ReactNode }) {
  const [tick, setTick] = useState(0);
  const [connected, setConnected] = useState(false);
  useEffect(() => {
    let socket: WebSocket;
    let retry: ReturnType<typeof setTimeout>;
    let debounce: ReturnType<typeof setTimeout>;
    let closed = false;
    const connect = () => {
      socket = new WebSocket(socketUrl());
      socket.onopen = () => { setConnected(true); setTick((t) => t + 1); };
      socket.onmessage = () => { clearTimeout(debounce); debounce = setTimeout(() => setTick((t) => t + 1), 150); };
      socket.onclose = () => { setConnected(false); if (!closed) retry = setTimeout(connect, 3000); };
    };
    connect();
    return () => { closed = true; clearTimeout(retry); clearTimeout(debounce); socket.close(); };
  }, []);
  return <Live.Provider value={{ tick, connected }}>{children}</Live.Provider>;
}

export function useApi<T>(path: string | null) {
  const { tick, connected } = useLive();
  const [state, setState] = useState<{ path: string | null; data?: T; error?: string }>({ path: null });
  const latest = useRef(0);
  const reload = useCallback(async () => {
    if (!path) return;
    const request = ++latest.current;
    try {
      const data = await api<T>(path);
      if (request === latest.current) setState({ path, data });
    } catch (error) {
      if (request === latest.current) setState((s) => ({ path, data: s.path === path ? s.data : undefined, error: (error as Error).message }));
    }
  }, [path]);
  useEffect(() => { reload(); }, [reload, tick]);
  useEffect(() => {
    if (connected) return;
    const timer = setInterval(reload, 4000);
    return () => clearInterval(timer);
  }, [connected, reload]);
  const current = state.path === path;
  return { data: current ? state.data : undefined, error: current ? state.error : undefined, loading: !current, reload };
}
