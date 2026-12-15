import type { Scan } from "../api/types";

const STAGE_LABELS: Record<string, string> = {
  idle: "Waiting",
  recon_planner: "Recon Planning",
  subfinder: "Subfinder",
  amass: "Amass",
  httpx: "httpx Live Check",
  katana: "Katana Crawl",
  scan_strategist: "Scan Strategy",
  nmap: "Nmap",
  template_selector: "Template Selection",
  nuclei: "Nuclei Scan",
  nuclei_generated: "Generated Template Scan",
  triage: "AI Triage",
  report: "Report",
  done: "Completed",
};

const STAGE_ORDER = [
  "recon_planner",
  "subfinder",
  "amass",
  "httpx",
  "katana",
  "scan_strategist",
  "nmap",
  "template_selector",
  "nuclei",
  "nuclei_generated",
  "triage",
  "report",
];

/** Live pipeline progress bar + stage labels. */
export function ScanStatus({ scan }: { scan: Scan }) {
  const activeIdx = STAGE_ORDER.indexOf(scan.current_stage);
  return (
    <div className="w-full">
      <div className="flex items-center justify-between text-xs text-slate-400 mb-2">
        <span>
          Stage: <span className="text-slate-100">{STAGE_LABELS[scan.current_stage] ?? scan.current_stage}</span>
        </span>
        <span>{scan.progress}%</span>
      </div>
      <div className="h-2 w-full rounded bg-slate-800 overflow-hidden">
        <div
          className="h-full rounded bg-gradient-to-r from-cyan-500 to-emerald-500 transition-all"
          style={{ width: `${scan.progress}%` }}
        />
      </div>
      <div className="mt-3 flex flex-wrap gap-1.5">
        {STAGE_ORDER.map((s, i) => (
          <span
            key={s}
            className={`px-2 py-0.5 rounded text-[11px] font-medium ${
              i < activeIdx
                ? "bg-emerald-500/20 text-emerald-300"
                : i === activeIdx
                  ? "bg-cyan-500/30 text-cyan-200 ring-1 ring-cyan-400"
                  : "bg-slate-800/60 text-slate-500"
            }`}
          >
            {STAGE_LABELS[s]}
          </span>
        ))}
      </div>
    </div>
  );
}
