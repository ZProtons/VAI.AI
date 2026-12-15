import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { listScans, stopScan } from "../api/client";
import type { Scan } from "../api/types";

export default function Dashboard() {
  const [scans, setScans] = useState<Scan[]>([]);
  const [err, setErr] = useState<string | null>(null);

  const load = async () => {
    try {
      setScans(await listScans());
      setErr(null);
    } catch (e) {
      setErr((e as Error).message);
    }
  };

  useEffect(() => {
    load();
    const t = setInterval(load, 3000);
    return () => clearInterval(t);
  }, []);

  const statusBadge = (s: string) => {
    const map: Record<string, string> = {
      pending: "bg-slate-500/20 text-slate-300",
      running: "bg-cyan-500/20 text-cyan-300",
      completed: "bg-emerald-500/20 text-emerald-300",
      failed: "bg-red-500/20 text-red-300",
      stopped: "bg-amber-500/20 text-amber-300",
    };
    return map[s] ?? map.pending;
  };

  return (
    <div>
      <div className="flex items-center justify-between mb-4">
        <h1 className="text-2xl font-bold text-white">Scan Dashboard</h1>
        <Link
          to="/new"
          className="px-4 py-2 rounded bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-semibold text-sm"
        >
          + New Scan
        </Link>
      </div>

      {err && (
        <div className="mb-4 rounded bg-red-500/10 border border-red-500/30 text-red-300 text-sm p-3">
          Could not reach the API: {err}. Is the backend running on :8000?
        </div>
      )}

      {scans.length === 0 && !err ? (
        <div className="text-center py-20 text-slate-500">
          <p className="text-lg">No scans yet.</p>
          <p className="text-sm mt-1">
            Start one from <Link className="text-cyan-400" to="/new">New Scan</Link>.
          </p>
        </div>
      ) : (
        <div className="space-y-2">
          {scans.map((s) => (
            <div
              key={s.id}
              className="rounded-lg border border-slate-800 bg-slate-900/50 p-4 hover:border-slate-700 transition-colors flex items-center gap-4"
            >
              <div className="flex-1 min-w-0">
                <div className="flex items-center gap-2">
                  <Link
                    to={`/scan/${s.id}`}
                    className="font-semibold text-slate-100 hover:text-cyan-300 truncate"
                  >
                    {s.target}
                  </Link>
                  <span
                    className={`px-2 py-0.5 rounded text-[11px] font-semibold ${statusBadge(
                      s.status
                    )}`}
                  >
                    {s.status}
                  </span>
                  {s.llm_used && (
                    <span className="text-[11px] text-emerald-400">AI</span>
                  )}
                </div>
                <div className="text-xs text-slate-500 mt-1">
                  {s.created_at ? new Date(s.created_at).toLocaleString() : s.id} · {s.profile}
                </div>
              </div>
              {s.status === "running" && (
                <>
                  <div className="w-40">
                    <div className="h-1.5 rounded bg-slate-800 overflow-hidden">
                      <div
                        className="h-full bg-cyan-500"
                        style={{ width: `${s.progress}%` }}
                      />
                    </div>
                    <div className="text-[11px] text-slate-500 mt-1">
                      {s.current_stage}
                    </div>
                  </div>
                  <button
                    onClick={async () => {
                      await stopScan(s.id);
                      load();
                    }}
                    className="text-xs px-3 py-1.5 rounded bg-slate-800 hover:bg-red-500/20 hover:text-red-300 text-slate-300"
                  >
                    Stop
                  </button>
                </>
              )}
              <Link
                to={`/scan/${s.id}`}
                className="text-sm text-cyan-400 hover:underline shrink-0"
              >
                View →
              </Link>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}
