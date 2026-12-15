import { RubElHizb, CrescentStar, CornerBrackets } from "./Emblems";
import type { Finding } from "../api/types";

type Dossier = {
  codename: string;
  classification: string;
  threat: string;
  narrative: string;
  vector: string;
};

/**
 * Dramatic briefings for every vulnerability class the lab solver breaches.
 * Each entry: a codename, a threat classification, a transmission-style
 * narrative, and the technical kill vector.
 */
const DOSSIERS: Array<{ match: RegExp; dossier: Dossier }> = [
  {
    match: /sqli|sql.injection/i,
    dossier: {
      codename: "ORACLE BREACH",
      classification: "INJECTION CLASS // DATA EXFILTRATION",
      threat: "THE DATABASE ANSWERS TO ANYONE WHO SPEAKS ITS LANGUAGE.",
      narrative:
        "The application confided in its memory without sanitizing a single word. User input was never quarantined — it was interpreted. We appended a UNION clause to a harmless search, and the engine stitched attacker tables beside its own. Every credential it guarded was laid bare in the response, in plaintext, on request.",
      vector:
        "UNION-based SQL injection on the search parameter → the users table exfiltrated row by row.",
    },
  },
  {
    match: /idor|autorize|shasigned|auth.bypass/i,
    dossier: {
      codename: "GHOST KEY",
      classification: "BROKEN ACCESS CONTROL // IDENTITY SPOOF",
      threat: "THE GATE CHECKED THE NUMBER, NEVER THE HAND THAT CARRIED IT.",
      narrative:
        "Every record in the system wears a number. The gate remembered the number — it forgot to ask who was presenting it. We changed one integer in the request and crossed the threshold into another citizen's life: their orders, their messages, their secrets. Some doors here are signed with a hash; the hash was computed client-side, so we forged the signature and the door obeyed.",
      vector:
        "Direct object reference manipulation (user_id enumeration) → cross-tenant data extraction; signature gates defeated by recomputing the client-side digest.",
    },
  },
  {
    match: /xss/i,
    dossier: {
      codename: "PHANTOM SCRIPT",
      classification: "INJECTION CLASS // CLIENT-SIDE EXECUTION",
      threat: "THE PAGE TRUSTED STRANGERS' WORDS AS ITS OWN FLESH.",
      narrative:
        "The reflection echoed every visitor's input straight into the page without armor. We sent a script tag and the browser could not tell attacker code from site code — it executed both. Anyone who follows a crafted link runs the payload in the site's own name: cookies, sessions, keystrokes, all within reach of the phantom.",
      vector:
        "Reflected XSS → unescaped HTML context renders <script> payloads verbatim in the response body.",
    },
  },
  {
    match: /ssti/i,
    dossier: {
      codename: "PUPPETEER",
      classification: "INJECTION CLASS // REMOTE CODE EXECUTION",
      threat: "THE ENGINE DOES NOT RENDER TEXT. IT COMPUTES IT.",
      narrative:
        "A template engine sits between the application and the user, and it was fed raw user input. Template syntax is not decoration — it is executed arithmetic. We submitted {{7*7}} and the server answered forty-nine. Today it was multiplication; tomorrow it is object traversal, subprocess spawn, full machine surrender. The puppeteer holds the strings.",
      vector:
        "Server-side template injection (Twig) → arithmetic expression evaluated server-side, confirming arbitrary code execution path.",
    },
  },
  {
    match: /csrf|content.type/i,
    dossier: {
      codename: "POSSESSED REQUEST",
      classification: "FORGERY CLASS // IDENTITY THEFT",
      threat: "THE SERVER OBEYED ANY HAND CARRYING THE VICTIM'S COOKIE.",
      narrative:
        "The endpoint accepted state-changing requests dressed in a content type browsers send cross-origin: text/plain. SameSite cookies rode along involuntarily. We crafted a plain-text body that the parser quietly accepted as JSON, and the victim's own browser signed and delivered the attack. The server updated the record and thanked the intruder.",
      vector:
        "Cross-site request forgery via Content-Type confusion → text/plain body parsed as JSON, state changed without a CSRF token.",
    },
  },
  {
    match: /hidden.endpoint|supersecret/i,
    dossier: {
      codename: "SEALED VAULT",
      classification: "BROKEN ACCESS CONTROL // HIDDEN SURFACE",
      threat: "WHAT THE FRONT END HIDES, THE BACK END STILL SERVES.",
      narrative:
        "The client-side script whispered of an admin sanctum — then pretended the visitor was never important enough to enter. Client-side role checks are theater; the sealed vault behind them has no lock of its own. We walked directly to /superSecretAdminStuff.php and the server opened without a question. 'Congrats, you've done admin things,' it replied.",
      vector:
        "Hidden admin endpoint recovered from client-side JavaScript → direct access bypasses the front-end authorization check entirely.",
    },
  },
  {
    match: /too.many.requests|rate.limit/i,
    dossier: {
      codename: "FLOODGATE",
      classification: "AVAILABILITY CLASS // THROTTLE BYPASS",
      threat: "THE FLOODGATE COUNTED THE WAVES — BUT NEVER CLOSED.",
      narrative:
        "A secret value hid behind a randomized identifier, trusting that volume would outlast the attacker. It miscalculated. We swept the entire key space — one request at a time, wave after wave — until the right number answered with the prize: 'You found the secret value.' Rate limits guard those who stop trying. We did not stop.",
      vector:
        "Unthrottled enumeration of secretValueHere.php?id=N (1–100) → randomized secret recovered by exhaustive sweep.",
    },
  },
  {
    match: /shift.payload/i,
    dossier: {
      codename: "PROTOCOL WHISPER",
      classification: "LOGIC CLASS // ORACLE-DRIVEN FORGERY",
      threat: "EVERY REJECTION WAS A MAP. WE FOLLOWED IT TO THE TREASURE.",
      narrative:
        "The endpoint refused each malformed submission — and in refusing, confessed exactly what it wanted. Field by field, the error oracle dictated the shape of the perfect payload: an agent id wearing a ULID crown, a timestamp within ten minutes of now, an action from a forbidden menu, a priority measured in integers. We whispered the protocol back to it, and the machine replied: 🎉 GOOD JOB — command accepted and queued.",
      vector:
        "Iterative error-message oracle → valid forged command payload assembled (id_+ULID, ms-timestamp, action, priority), command queued server-side.",
    },
  },
  {
    match: /hidden.param|hiddendashboard/i,
    dossier: {
      codename: "UNSEEN DOOR",
      classification: "RECON CLASS // PARAMETER MINING",
      threat: "SOME DOORS HAVE NO HINGES. THEY OPEN ONLY WHEN NAMED.",
      narrative:
        "The dashboard rendered its welcome to everyone — and its secrets to no one, until the right incantation was spoken. An unnamed query parameter waited in the dark, findable only by param-mining wordlists. Speak its name, and the wall dissolves into a control room.",
      vector: "Hidden query parameter discovery → undocumented parameter unlocks restricted dashboard state.",
    },
  },
  {
    match: /session|monitor/i,
    dossier: {
      codename: "SHAPESHIFTER",
      classification: "SESSION CLASS // TOKEN ANALYSIS",
      threat: "EVERY REFRESH FORGES A NEW FACE. SOME FACES ARE PREDICTABLE.",
      narrative:
        "The session mechanism regenerates identity on demand — a fresh token with every refresh. If the forge is weak, the sequence tells its own fortune: predict the next face, and you are whoever you wish to be.",
      vector: "Session refresh endpoint → token capture for entropy and predictability analysis.",
    },
  },
];

const FALLBACK_DOSSIER: Dossier = {
  codename: "SIGNAL ANOMALY",
  classification: "RECON CLASS // SIGNATURE DETECTED",
  threat: "SOMETHING ANSWERED THAT SHOULD NOT HAVE ANSWERED.",
  narrative:
    "A probe crossed the perimeter and came back changed. The signature matched a known hostile pattern; the perimeter registered contact. Correlate the evidence below before the trail goes cold.",
  vector: "Nuclei signature match → manual correlation recommended.",
};

export function dossierFor(finding: Finding): Dossier {
  const id = finding.template_id || "";
  const summary = finding.summary || finding.template_name || "";
  for (const { match, dossier } of DOSSIERS) {
    if (match.test(id) || match.test(summary)) return dossier;
  }
  return FALLBACK_DOSSIER;
}

/**
 * Futuristic threat-dossier panel: black glass, red/green duotone,
 * a slowly turning Rub el Hizb watermark and a crescent-star sigil.
 */
export function VulnDossier({ finding }: { finding: Finding }) {
  const d = dossierFor(finding);
  const extracted = formatExtracted(finding.extracted);

  return (
    <div className="relative overflow-hidden rounded-lg border border-red-500/30 bg-black shadow-[0_0_24px_rgba(239,68,68,0.15)]">
      {/* rotating Rub el Hizb watermark */}
      <RubElHizb
        className="absolute -right-10 -bottom-14 w-56 h-56 text-red-500/[0.07] animate-spin-slower"
        strokeWidth={2}
        centerDot={false}
      />
      {/* second watermark, green, counter-positioned */}
      <RubElHizb
        className="absolute -left-12 -top-12 w-40 h-40 text-emerald-500/[0.07] animate-spin-slower-reverse"
        strokeWidth={2}
        centerDot={false}
      />
      {/* scanline sweep */}
      <div className="pointer-events-none absolute inset-0 overflow-hidden">
        <div className="animate-scanline h-1/3 w-full bg-gradient-to-b from-transparent via-emerald-400/[0.04] to-transparent" />
      </div>

      <CornerBrackets className="text-red-500/60" />

      <div className="relative p-4">
        {/* header strip */}
        <div className="flex items-start justify-between gap-3">
          <div>
            <div className="flex items-center gap-2">
              <RubElHizb className="w-4 h-4 text-red-500" strokeWidth={6} />
              <h4 className="text-base font-black tracking-[0.25em] text-white uppercase">
                {d.codename}
              </h4>
            </div>
            <p className="mt-1 font-mono text-[10px] tracking-[0.2em] text-emerald-400 uppercase">
              {d.classification}
            </p>
          </div>
          {/* the crescent and star, slipped quietly into the sigil slot */}
          <div className="shrink-0 text-right">
            <CrescentStar className="w-7 h-7 text-emerald-400/90 ml-auto" />
            <p className="mt-0.5 font-mono text-[9px] tracking-widest text-emerald-400/70">
              SECTOR CLEARED
            </p>
          </div>
        </div>

        {/* threat headline */}
        <p className="mt-3 font-mono text-[11px] tracking-[0.15em] text-red-400 uppercase animate-pulse-glow">
          ▸ {d.threat}
        </p>

        {/* narrative */}
        <p className="mt-2 text-sm leading-relaxed text-slate-200">
          {d.narrative}
        </p>

        {/* kill vector */}
        <div className="mt-3 border-l-2 border-emerald-500/60 pl-3">
          <p className="font-mono text-[10px] tracking-[0.2em] text-emerald-500 uppercase">
            Kill vector
          </p>
          <p className="mt-0.5 text-xs text-emerald-200/90">{d.vector}</p>
        </div>

        {/* transmission log — extracted proof */}
        {extracted.length > 0 && (
          <div className="mt-4 rounded border border-emerald-500/30 bg-emerald-950/20 p-3">
            <div className="flex items-center gap-2 mb-2">
              <span className="w-1.5 h-1.5 rounded-full bg-emerald-400 animate-pulse" />
              <p className="font-mono text-[10px] tracking-[0.25em] text-emerald-400 uppercase">
                Transmission log // proof captured
              </p>
            </div>
            <div className="font-mono text-xs text-emerald-200 space-y-1">
              {extracted.map((item, i) => (
                <div key={i} className="break-all">
                  <span className="text-emerald-500 select-none">&gt; </span>
                  {item}
                </div>
              ))}
            </div>
          </div>
        )}

        {/* footer strip */}
        <div className="mt-3 flex items-center justify-between font-mono text-[9px] tracking-[0.2em] text-slate-500 uppercase">
          <span>{finding.template_id}</span>
          <span className="text-red-500/70">VAI.AI // LAB SOLVER</span>
        </div>
      </div>
    </div>
  );
}

export function formatExtracted(extracted: Finding["extracted"]): string[] {
  if (!extracted) return [];
  if (Array.isArray(extracted)) return extracted.map(String);
  if (typeof extracted === "object") {
    return Object.entries(extracted).flatMap(([k, v]) =>
      Array.isArray(v) ? v.map((item) => `${k}: ${item}`) : [`${k}: ${v}`]
    );
  }
  return [String(extracted)];
}
