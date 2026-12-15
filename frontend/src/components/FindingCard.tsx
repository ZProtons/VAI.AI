import type { Finding } from "../api/types";
import { CrescentStar } from "./Emblems";
import { VulnDossier, formatExtracted } from "./VulnDossier";

const SEV_STYLES: Record<string, string> = {
  critical: "bg-red-500/20 text-red-300 ring-red-500/40",
  high: "bg-orange-500/20 text-orange-300 ring-orange-500/40",
  medium: "bg-amber-500/20 text-amber-300 ring-amber-500/40",
  low: "bg-blue-500/20 text-blue-300 ring-blue-500/40",
  info: "bg-slate-500/20 text-slate-300 ring-slate-500/40",
};

function isLabSolverFinding(finding: Finding): boolean {
  return finding.template_id.startsWith("lab-");
}

export function FindingCard({ finding }: { finding: Finding }) {
  const sev = finding.ai_severity || finding.severity || "info";
  const dup = finding.duplicate_of ? "duplicate" : null;
  const isLab = isLabSolverFinding(finding);
  const extracted = formatExtracted(finding.extracted);

  return (
    <div className="rounded-lg border border-slate-800 bg-slate-900/60 p-4 hover:border-slate-700 transition-colors">
      <div className="flex items-start justify-between gap-3">
        <div className="min-w-0">
          <div className="flex items-center gap-2 flex-wrap">
            <span
              className={`px-2 py-0.5 rounded text-[11px] font-bold uppercase ring-1 ${
                SEV_STYLES[sev] ?? SEV_STYLES.info
              }`}
            >
              {sev}
            </span>
            {isLab && (
              <span className="px-2 py-0.5 rounded text-[11px] font-bold uppercase tracking-wider bg-black text-emerald-300 ring-1 ring-emerald-500/50 flex items-center gap-1.5">
                <CrescentStar className="w-3 h-3 text-emerald-400" />
                Lab Solved
              </span>
            )}
            {dup && <span className="text-[11px] text-slate-500">duplicate</span>}
            {finding.ai_processed && (
              <span className="text-[11px] text-emerald-400 flex items-center gap-1">
                <span className="w-1.5 h-1.5 rounded-full bg-emerald-400" />
                AI-triaged
              </span>
            )}
          </div>
          <h3 className="mt-1.5 font-semibold text-slate-100 truncate">
            {finding.summary || finding.template_name || finding.template_id}
          </h3>
          <p className="text-xs text-slate-400 mt-0.5 break-all">
            {finding.target}
            {finding.template_id ? ` · ${finding.template_id}` : ""}
          </p>
        </div>
        {typeof finding.ai_score === "number" && (
          <div className="text-right shrink-0">
            <div className="text-lg font-bold text-slate-100">{finding.ai_score}</div>
            <div className="text-[10px] uppercase text-slate-500">risk score</div>
          </div>
        )}
      </div>

      {(finding.explanation || finding.description) && (
        <p className="mt-3 text-sm text-slate-300 leading-relaxed">
          {finding.explanation || finding.description}
        </p>
      )}
      {finding.remediation && (
        <div className="mt-2 rounded bg-slate-800/50 px-3 py-2 text-xs text-emerald-300">
          <span className="font-semibold text-emerald-200">Remediate: </span>
          {finding.remediation}
        </div>
      )}

      {isLab && (
        <div className="mt-4">
          <VulnDossier finding={finding} />
        </div>
      )}

      {extracted.length > 0 && !isLab && (
        <div className="mt-3 rounded bg-slate-800/50 border border-slate-700 p-3">
          <div className="text-xs font-semibold text-slate-300 mb-2">Extracted Data</div>
          <div className="font-mono text-xs text-slate-200 space-y-1">
            {extracted.map((item, i) => (
              <div key={i} className="break-all">
                {item}
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}
