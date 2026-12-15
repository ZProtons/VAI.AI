import type { Target } from "../api/types";

/**
 * Simple host/subdomain tree grouped by top-level domain.
 * A lightweight alternative to a heavy map library.
 */
export function ReconMap({ targets }: { targets: Target[] }) {
  if (targets.length === 0) {
    return <div className="text-sm text-slate-500 italic">No targets discovered yet.</div>;
  }

  const groups = new Map<string, Target[]>();
  for (const t of targets) {
    const parts = t.hostname.split(".");
    const tld = parts.length > 1 ? parts.slice(-2).join(".") : t.hostname;
    const list = groups.get(tld) ?? [];
    list.push(t);
    groups.set(tld, list);
  }

  return (
    <div className="space-y-4">
      {[...groups.entries()].map(([tld, list]) => (
        <div key={tld}>
          <div className="flex items-center gap-2 mb-2">
            <span className="text-cyan-400 font-mono text-sm font-semibold">{tld}</span>
            <span className="text-xs text-slate-500">{list.length} host(s)</span>
          </div>
          <div className="space-y-1">
            {list.map((t) => (
              <div
                key={t.id}
                className="flex items-center gap-2 text-sm px-2 py-1 rounded bg-slate-900/40 hover:bg-slate-800/60"
              >
                <span
                  className={`w-2 h-2 rounded-full shrink-0 ${
                    t.is_live ? "bg-emerald-400" : "bg-slate-600"
                  }`}
                  title={t.is_live ? "live" : "not live"}
                />
                <span className="font-mono text-slate-200">{t.hostname}</span>
                {t.ip && <span className="text-xs text-slate-500">{t.ip}</span>}
                {t.status_code != null && (
                  <span className="text-xs text-slate-400">HTTP {t.status_code}</span>
                )}
                {(t.tech ?? []).length > 0 && (
                  <span className="text-[11px] text-cyan-500 truncate">
                    {(t.tech ?? []).slice(0, 3).join(" · ")}
                  </span>
                )}
              </div>
            ))}
          </div>
        </div>
      ))}
    </div>
  );
}
