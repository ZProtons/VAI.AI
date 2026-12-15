import { Link, NavLink, Outlet } from "react-router-dom";
import { RubElHizb, CrescentStar } from "./Emblems";

const nav = [
  { to: "/", label: "Dashboard" },
  { to: "/new", label: "New Scan" },
];

export default function Layout() {
  return (
    <div className="min-h-screen flex flex-col">
      <header className="sticky top-0 z-10 border-b border-slate-800 bg-slate-950/90 backdrop-blur">
        <div className="max-w-5xl mx-auto px-4 py-3 flex items-center gap-6">
          <Link to="/" className="flex items-center gap-2">
            {/* Rub el Hizb sigil with a crescent-star tucked in its corner */}
            <span className="relative inline-block">
              <RubElHizb className="w-7 h-7 text-red-500" strokeWidth={6} />
              <CrescentStar className="absolute -bottom-0.5 -right-1 w-3 h-3 text-emerald-400" />
            </span>
            <span className="text-lg font-bold text-white tracking-wide">VAI.AI</span>
            <span className="text-xs text-emerald-400 font-mono tracking-wider hidden sm:inline">
              AI Vulnerability Scanner
            </span>
          </Link>
          <nav className="flex gap-1 ml-auto">
            {nav.map((n) => (
              <NavLink
                key={n.to}
                to={n.to}
                end={n.to === "/"}
                className={({ isActive }) =>
                  `px-3 py-1.5 rounded text-sm font-medium ${
                    isActive
                      ? "bg-cyan-500/15 text-cyan-300"
                      : "text-slate-400 hover:text-slate-200 hover:bg-slate-800/50"
                  }`
                }
              >
                {n.label}
              </NavLink>
            ))}
          </nav>
        </div>
      </header>
      <main className="flex-1 max-w-5xl w-full mx-auto px-4 py-6">
        <Outlet />
      </main>
      <footer className="border-t border-slate-800 py-4 text-center text-xs text-slate-600">
        VAI.AI — LLM-driven vulnerability assessment pipeline
      </footer>
    </div>
  );
}
