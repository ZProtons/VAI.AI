import type { WsEvent } from "../api/types";

/**
 * Renders the most-recent AI insight bubbles from live WebSocket events:
 * recon plan rationale, scan strategy, template selection, and triage.
 */
export function AIInsight({ events }: { events: WsEvent[] }) {
  const interesting = events
    .filter((e) => ["recon_planner", "scan_strategist", "template_selector", "triage"].includes(e.type))
    .slice(-4)
    .reverse();

  if (interesting.length === 0) {
    return (
      <div className="text-sm text-slate-500 italic">
        Waiting for AI decisions… they will appear here as the pipeline runs.
      </div>
    );
  }

  return (
    <div className="space-y-3">
      {interesting.map((e, i) => {
        const title = (e.stage as string) ?? e.type;
        const source =
          "recon_plan" in e
            ? (e.recon_plan as { _source?: string })?._source
            : "strategy" in e
              ? (e.strategy as { _source?: string })?._source
              : "selected" in e
                ? "LLM/heuristic"
                : e.type === "triage"
                  ? "AI triage"
                  : "";
        return (
          <div
            key={i}
            className="rounded-lg border border-cyan-900/50 bg-cyan-950/20 p-3 text-sm"
          >
            <div className="flex items-center gap-2">
              <span className="text-cyan-300 font-semibold text-xs uppercase tracking-wide">
                {title}
              </span>
              {source && (
                <span className="text-[10px] text-cyan-500/80 bg-cyan-500/10 px-1.5 rounded">
                  {source}
                </span>
              )}
            </div>
            <p className="mt-1 text-slate-300">
              {typeof e.message === "string" ? e.message : JSON.stringify(e.message).slice(0, 200)}
            </p>
            {"rationale" in e && (e.rationale as string) && (
              <p className="mt-1 text-xs text-slate-500 italic">{e.rationale as string}</p>
            )}
          </div>
        );
      })}
    </div>
  );
}
