import { useState } from "react";
import type { WsEvent } from "../api/types";

/**
 * Shows AI-generated Nuclei template YAML, with copy-to-clipboard.
 * Watches live events for a `template_generated` event.
 */
export function TemplateViewer({ events }: { events: WsEvent[] }) {
  const [copied, setCopied] = useState(false);
  const gen = events.filter((e) => e.type === "template_generated").slice(-1)[0];
  const content = gen && typeof gen.content === "string" ? (gen.content as string) : null;

  if (!content) {
    return (
      <div className="text-sm text-slate-500 italic">
        No generated template yet. When the AI creates a custom Nuclei template it
        will appear here.
      </div>
    );
  }

  const copy = async () => {
    await navigator.clipboard.writeText(content);
    setCopied(true);
    setTimeout(() => setCopied(false), 1500);
  };

  return (
    <div>
      <div className="flex items-center justify-between mb-2">
        <span className="text-xs text-cyan-300 font-medium">
          Generated template · {(gen.name as string) ?? "ai-generated"}
        </span>
        <button
          onClick={copy}
          className="text-xs px-2 py-1 rounded bg-slate-800 hover:bg-slate-700 text-slate-300"
        >
          {copied ? "Copied" : "Copy YAML"}
        </button>
      </div>
      <pre className="rounded-lg bg-black/40 border border-slate-800 p-3 text-xs text-slate-300 overflow-x-auto max-h-72">
        {content}
      </pre>
    </div>
  );
}
