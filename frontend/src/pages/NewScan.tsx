import { useState } from "react";
import { useNavigate } from "react-router-dom";
import { createScan } from "../api/client";

const PROFILES = [
  { id: "stealth", label: "Stealth", desc: "Low &amp; slow; passive-only where possible." },
  { id: "quick", label: "Quick", desc: "Fast pass over top-1000 ports &amp; high-signal templates." },
  { id: "aggressive", label: "Aggressive", desc: "Full port range, vuln scripts, deep crawl." },
];

export default function NewScan() {
  const nav = useNavigate();
  const [target, setTarget] = useState("");
  const [profile, setProfile] = useState("quick");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);

  const submit = async (e: React.FormEvent) => {
    e.preventDefault();
    setErr(null);
    setBusy(true);
    try {
      const scan = await createScan(target.trim(), profile);
      nav(`/scan/${scan.id}`);
    } catch (ex) {
      setErr((ex as Error).message);
      setBusy(false);
    }
  };

  return (
    <div className="max-w-xl">
      <h1 className="text-2xl font-bold text-white mb-1">New Scan</h1>
      <p className="text-sm text-slate-400 mb-6">
        Configure a target and scan profile. The AI pipeline will plan recon,
        scan, and triage automatically.
      </p>

      <form onSubmit={submit} className="space-y-6">
        <div>
          <label className="block text-sm font-medium text-slate-300 mb-1.5">
            Target (domain or IP)
          </label>
          <input
            value={target}
            onChange={(e) => setTarget(e.target.value)}
            required
            placeholder="example.com"
            className="w-full rounded-lg bg-slate-900 border border-slate-700 px-3 py-2.5 text-slate-100 focus:border-cyan-500 focus:outline-none"
          />
        </div>

        <div>
          <label className="block text-sm font-medium text-slate-300 mb-2">
            Scan profile
          </label>
          <div className="grid gap-2">
            {PROFILES.map((p) => (
              <label
                key={p.id}
                className={`flex items-start gap-3 rounded-lg border p-3 cursor-pointer transition-colors ${
                  profile === p.id
                    ? "border-cyan-500 bg-cyan-500/10"
                    : "border-slate-700 hover:border-slate-600"
                }`}
              >
                <input
                  type="radio"
                  name="profile"
                  value={p.id}
                  checked={profile === p.id}
                  onChange={() => setProfile(p.id)}
                  className="mt-1"
                />
                <div>
                  <div className="font-medium text-slate-100">{p.label}</div>
                  <div
                    className="text-xs text-slate-400"
                    dangerouslySetInnerHTML={{ __html: p.desc }}
                  />
                </div>
              </label>
            ))}
          </div>
        </div>

        {err && (
          <div className="rounded bg-red-500/10 border border-red-500/30 text-red-300 text-sm p-3">
            {err}
          </div>
        )}

        <button
          type="submit"
          disabled={busy || !target.trim()}
          className="w-full rounded-lg bg-cyan-500 hover:bg-cyan-400 disabled:opacity-50 disabled:cursor-not-allowed text-slate-950 font-semibold py-2.5"
        >
          {busy ? "Starting…" : "Start Scan"}
        </button>
      </form>
    </div>
  );
}
