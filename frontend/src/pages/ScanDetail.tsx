import { useEffect, useState } from "react";
import { Link, useParams } from "react-router-dom";
import { getScan, reportUrl, stopScan } from "../api/client";
import type { Scan } from "../api/types";
import { FindingCard } from "../components/FindingCard";
import { AIInsight } from "../components/AIInsight";
import { TemplateViewer } from "../components/TemplateViewer";
import { ReconMap } from "../components/ReconMap";
import { ScanStatus } from "../components/ScanStatus";
import { useScanResults } from "../hooks/useScanResults";
import { useScanWebSocket } from "../hooks/useScanWebSocket";

export default function ScanDetail() {
  const { id: rawId } = useParams<{ id: string }>();
  const id = rawId ?? null;
  const [scan, setScan] = useState<Scan | null>(null);
  const [tab, setTab] = useState<"findings" | "targets" | "ai" | "report">("findings");
  const { data: results } = useScanResults(id, true);
  const ws = useScanWebSocket(id);

  // Poll the scan row to refresh progress/status when not using WS.
  useEffect(() => {
    if (!id) return;
    const load = async () => setScan(await getScan(id));
    load();
    const t = setInterval(load, 1500);
    return () => clearInterval(t);
  }, [id]);

  if (!scan) {
    return <div className="text-slate-500">Loading scan…</div>;
  }

  const findings = results?.findings ?? [];
  const targets = results?.targets ?? [];
  const done = scan.status === "completed" || scan.status === "failed" || scan.status === "stopped";
  const sevCount = (s: string) =>
    findings.filter((f) => (f.ai_severity || f.severity || "info") === s).length;

  return (
    <div>
      <div className="flex items-center justify-between mb-4">
        <div>
          <div className="flex items-center gap-2">
            <h1 className="text-2xl font-bold text-white">{scan.target}</h1>
            <span
              className={`px-2 py-0.5 rounded text-xs font-semibold ${
                scan.status === "running"
                  ? "bg-cyan-500/20 text-cyan-300"
                  : "bg-emerald-500/20 text-emerald-300"
              }`}
            >
              {scan.status}
            </span>
          </div>
          <p className="text-sm text-slate-500 mt-0.5">
            {scan.id} · profile {scan.profile} · LLM {scan.llm_used ? "used" : "heuristic"}
          </p>
        </div>
        {scan.status === "running" && (
          <button
            onClick={async () => {
              await stopScan(scan.id);
            }}
            className="text-sm px-3 py-1.5 rounded bg-slate-800 hover:bg-red-500/20 hover:text-red-300 text-slate-300"
          >
            Stop scan
          </button>
        )}
      </div>

      <div className="mb-6">
        <ScanStatus scan={scan} />
      </div>

      {/* Severity chips */}
      <div className="flex flex-wrap gap-2 mb-6">
        {["critical", "high", "medium", "low", "info"].map((s) => {
          const n = sevCount(s);
          const color: Record<string, string> = {
            critical: "bg-red-500/20 text-red-300",
            high: "bg-orange-500/20 text-orange-300",
            medium: "bg-amber-500/20 text-amber-300",
            low: "bg-blue-500/20 text-blue-300",
            info: "bg-slate-500/20 text-slate-300",
          };
          return (
            <div
              key={s}
              className={`px-3 py-1.5 rounded text-sm font-medium ${color[s]}`}
            >
              {s}: {n}
            </div>
          );
        })}
      </div>

      {/* Tabs */}
      <div className="flex gap-1 border-b border-slate-800 mb-4">
        {(["findings", "targets", "ai", "report"] as const).map((t) => (
          <button
            key={t}
            onClick={() => setTab(t)}
            className={`px-4 py-2 text-sm font-medium border-b-2 -mb-px ${
              tab === t
                ? "border-cyan-500 text-cyan-300"
                : "border-transparent text-slate-500 hover:text-slate-300"
            }`}
          >
            {t === "ai" ? "AI Insights" : t[0].toUpperCase() + t.slice(1)}
          </button>
        ))}
      </div>

      {/* Tab content */}
      {tab === "findings" && (
        <div className="space-y-3">
          {findings.length === 0 ? (
            <div className="text-sm text-slate-500 py-8 text-center">
              {done
                ? "No findings reported."
                : "Findings appear here as the scan runs…"}
            </div>
          ) : (
            findings.map((f) => <FindingCard key={f.id} finding={f} />)
          )}
        </div>
      )}

      {tab === "targets" && <ReconMap targets={targets} />}

      {tab === "ai" && (
        <div className="space-y-6">
          <section>
            <h2 className="text-sm font-semibold text-slate-300 mb-3">Live AI decisions</h2>
            <AIInsight events={ws.events} />
          </section>
          <section>
            <h2 className="text-sm font-semibold text-slate-300 mb-3">Generated Nuclei template</h2>
            <TemplateViewer events={ws.events} />
          </section>
        </div>
      )}

      {tab === "report" && (
        <div className="space-y-3">
          {!done && (
            <div className="text-sm text-slate-500">
              Report generates once the scan completes.
            </div>
          )}
          {done && (
            <div className="flex flex-wrap gap-3">
              <a
                href={reportUrl(scan.id, "json")}
                target="_blank"
                className="text-sm px-4 py-2 rounded bg-slate-800 hover:bg-slate-700 text-slate-200"
              >
                Download JSON
              </a>
              <a
                href={reportUrl(scan.id, "html")}
                target="_blank"
                className="text-sm px-4 py-2 rounded bg-slate-800 hover:bg-slate-700 text-slate-200"
              >
                Open HTML report
              </a>
              <Link
                to="/"
                className="text-sm px-4 py-2 rounded bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-medium"
              >
                Back to dashboard
              </Link>
            </div>
          )}
        </div>
      )}
    </div>
  );
}
