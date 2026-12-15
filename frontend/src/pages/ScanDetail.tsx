import { useEffect, useState, useMemo } from "react";
import { Link, useParams } from "react-router-dom";
import { getScan, reportUrl, stopScan } from "../api/client";
import type { Scan } from "../api/types";
import { FindingCard } from "../components/FindingCard";
import { AIInsight } from "../components/AIInsight";
import { TemplateViewer } from "../components/TemplateViewer";
import { ReconMap } from "../components/ReconMap";
import { ScanStatus } from "../components/ScanStatus";
import { RubElHizb, CrescentStar } from "../components/Emblems";
import { useScanResults } from "../hooks/useScanResults";
import { useScanWebSocket } from "../hooks/useScanWebSocket";

type Tab = "findings" | "targets" | "ai" | "lab" | "report";

export default function ScanDetail() {
  const { id: rawId } = useParams<{ id: string }>();
  const id = rawId ?? null;
  const [scan, setScan] = useState<Scan | null>(null);
  const [tab, setTab] = useState<Tab>("findings");
  const { data: results } = useScanResults(id, true);
  const ws = useScanWebSocket(id);

  const findings = results?.findings ?? [];
  const targets = results?.targets ?? [];
  const done = scan?.status === "completed" || scan?.status === "failed" || scan?.status === "stopped";
  const sevCount = (s: string) =>
    findings.filter((f) => (f.ai_severity || f.severity || "info") === s).length;

  const labFindings = useMemo(
    () => findings.filter((f) => f.template_id.startsWith("lab-")),
    [findings]
  );
  const hasLabFindings = labFindings.length > 0;

  const tabs: Tab[] = useMemo(
    () => {
      const base: Tab[] = ["findings", "targets", "ai"];
      if (hasLabFindings) base.push("lab");
      base.push("report");
      return base;
    },
    [hasLabFindings]
  );

  // Poll the scan row to refresh progress/status when not using WS.
  useEffect(() => {
    if (!id) return;
    const load = async () => setScan(await getScan(id));
    load();
    const t = setInterval(load, 1500);
    return () => clearInterval(t);
  }, [id]);

  // Only allow switching to "lab" tab if it exists
  useEffect(() => {
    if (tab === "lab" && !hasLabFindings) {
      setTab("findings");
    }
  }, [tab, hasLabFindings]);

  if (!scan) {
    return <div className="text-slate-500">Loading scan…</div>;
  }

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
            {hasLabFindings && <span className="ml-2 px-2 py-0.5 rounded text-xs bg-purple-500/20 text-purple-300">Lab Solved</span>}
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
        {tabs.map((t) => (
          <button
            key={t}
            onClick={() => setTab(t)}
            className={`px-4 py-2 text-sm font-medium border-b-2 -mb-px ${
              tab === t
                ? "border-cyan-500 text-cyan-300"
                : "border-transparent text-slate-500 hover:text-slate-300"
            }`}
          >
            {t === "ai" ? "AI Insights" : t === "lab" ? "Lab Proof" : t[0].toUpperCase() + t.slice(1)}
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

      {tab === "lab" && hasLabFindings && (
        <div className="space-y-4">
          <div className="relative overflow-hidden rounded-lg border border-red-500/30 bg-black p-5">
            <RubElHizb
              className="absolute right-4 top-1/2 -translate-y-1/2 w-28 h-28 text-red-500/[0.08] animate-spin-slower"
              strokeWidth={3}
              centerDot={false}
            />
            <CrescentStar className="absolute right-6 top-6 w-4 h-4 text-emerald-400/60" />
            <div className="flex items-center gap-3">
              <RubElHizb className="w-8 h-8 text-red-500" strokeWidth={5} />
              <div>
                <h2 className="text-xl font-black tracking-[0.3em] text-white uppercase">
                  Solution Accepted
                </h2>
                <p className="mt-1 font-mono text-[10px] tracking-[0.25em] text-emerald-400 uppercase">
                  Lab solver // proof of exploitation · {labFindings.length} transmission
                  {labFindings.length === 1 ? "" : "s"} captured
                </p>
              </div>
            </div>
          </div>
          {labFindings.map((f) => <FindingCard key={f.id} finding={f} />)}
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
