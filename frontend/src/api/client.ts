import type { Finding, Report, Results, Scan } from "./types";

// Use same-origin when served behind the Vite dev proxy, else the backend host.
const BASE =
  typeof window !== "undefined" && window.location.hostname === "localhost"
    ? "http://localhost:8000"
    : "";

async function json<T>(res: Response): Promise<T> {
  if (!res.ok) {
    const text = await res.text();
    throw new Error(`API ${res.status}: ${text.slice(0, 200)}`);
  }
  return res.json() as Promise<T>;
}

export async function createScan(
  target: string,
  profile: string
): Promise<Scan> {
  const res = await fetch(`${BASE}/api/scan`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ target, profile }),
  });
  return json<Scan>(res);
}

export async function getScan(id: string): Promise<Scan> {
  const res = await fetch(`${BASE}/api/scan/${id}`);
  return json<Scan>(res);
}

export async function listScans(): Promise<Scan[]> {
  const res = await fetch(`${BASE}/api/scan`);
  return json<Scan[]>(res);
}

export async function stopScan(id: string): Promise<{ cancelled: boolean }> {
  const res = await fetch(`${BASE}/api/scan/${id}/stop`, { method: "POST" });
  return json(res);
}

export async function getResults(id: string): Promise<Results> {
  const res = await fetch(`${BASE}/api/results/${id}`);
  return json<Results>(res);
}

export async function getFindings(id: string): Promise<Finding[]> {
  const res = await fetch(`${BASE}/api/results/${id}/findings`);
  return json<Finding[]>(res);
}

export async function getReports(id: string): Promise<Report[]> {
  const res = await fetch(`${BASE}/api/reports/${id}`);
  return json<Report[]>(res);
}

export function reportUrl(id: string, kind: "json" | "html"): string {
  return `${BASE}/api/reports/${id}/${kind}`;
}
