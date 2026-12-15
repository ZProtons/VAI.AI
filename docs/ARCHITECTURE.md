# AI Vulnerability Scanner — Full Architecture


┌─────────────────────────────────────────────────────────────┐
│                        React Frontend                        │
│  Dashboard │ Scan Config │ Live Results │ AI Insights │ Reports │
└─────────────────────────┬───────────────────────────────────┘
                          │ REST + WebSocket
┌─────────────────────────▼───────────────────────────────────┐
│                     FastAPI Backend                          │
│  /api/scan  │  /api/results  │  /api/ai  │  /ws/live        │
└──────┬──────────────┬──────────────────┬────────────────────┘
       │              │                  │
┌──────▼──────┐  ┌────▼────────┐  ┌─────▼──────────────────┐
│   Recon     │  │  Scanning   │  │      AI Layer           │
│  Orchestr.  │  │  Orchestr.  │  │  (OpenAI / Claude API)  │
│             │  │             │  │                         │
│ • Subfinder │  │ • Nmap      │  │ • Recon Decision Engine │
│ • Amass     │  │ • httpx     │  │ • Template Selector     │
│ • Katana    │  │ • Nuclei    │  │ • Template Generator    │
└──────┬──────┘  └────┬────────┘  │ • Finding Triage       │
       │              │           └─────────────────────────┘
┌──────▼──────────────▼──────────────────────────────────────┐
│                    SQLite / PostgreSQL DB                    │
│        Scans │ Findings │ Targets │ Templates │ Reports      │
└─────────────────────────────────────────────────────────────┘
```

---

## Pipeline Flow

```
Target Input
     │
     ▼
[AI: Recon Planner]  ← decides which recon tools to run & with what flags
     │
     ▼
[Subfinder + Amass]  → subdomains list
     │
     ▼
[httpx]              → live hosts, status codes, tech fingerprint
     │
     ▼
[AI: Scan Strategist] ← looks at tech stack, decides scan depth & templates
     │
     ├──► [Nmap]      → open ports, service versions, OS detection
     │
     └──► [AI: Template Selector] ← picks relevant Nuclei templates from library
               │
               ▼
           [Nuclei]   → runs selected templates against live hosts
               │
               ▼
     [AI: Template Generator] ← if no template matches a detected tech/vuln
               │
               ▼
           [Nuclei]   → runs newly generated template
               │
               ▼
     [AI: Finding Triage] ← deduplicates, scores, explains each finding
               │
               ▼
         [Report Generator] → HTML / PDF / JSON report
```

---

## Directory Structure

```
vulnscanner/
├── backend/
│   ├── main.py                    # FastAPI app entrypoint
│   ├── config.py                  # Settings (API keys, tool paths)
│   ├── database.py                # SQLAlchemy models + session
│   │
│   ├── api/
│   │   ├── scans.py               # POST /scan, GET /scan/{id}
│   │   ├── results.py             # GET /results/{scan_id}
│   │   ├── ai.py                  # POST /ai/explain, /ai/generate-template
│   │   └── websocket.py           # WS /ws/live/{scan_id}
│   │
│   ├── core/
│   │   ├── pipeline.py            # Main orchestration loop
│   │   ├── task_queue.py          # Celery or asyncio task runner
│   │   └── events.py              # Event bus for live streaming
│   │
│   ├── tools/
│   │   ├── base.py                # BaseTool class
│   │   ├── subfinder.py           # Subfinder wrapper
│   │   ├── amass.py               # Amass wrapper
│   │   ├── httpx_tool.py          # httpx wrapper
│   │   ├── katana.py              # Katana crawler wrapper
│   │   ├── nmap.py                # Nmap wrapper (python-nmap)
│   │   └── nuclei.py              # Nuclei wrapper + template mgmt
│   │
│   ├── ai/
│   │   ├── client.py              # LLM client (OpenAI / Anthropic)
│   │   ├── recon_planner.py       # Decides recon strategy
│   │   ├── scan_strategist.py     # Decides scan depth & approach
│   │   ├── template_selector.py   # Picks Nuclei templates
│   │   ├── template_generator.py  # Generates new Nuclei YAML
│   │   └── finding_triage.py      # Scores, dedupes, explains findings
│   │
│   └── models/
│       ├── scan.py                # Scan DB model
│       ├── finding.py             # Finding DB model
│       └── target.py              # Target DB model
│
├── frontend/
│   ├── src/
│   │   ├── pages/
│   │   │   ├── Dashboard.tsx      # Overview of all scans
│   │   │   ├── NewScan.tsx        # Scan configuration form
│   │   │   ├── ScanDetail.tsx     # Live results + AI insights
│   │   │   └── Report.tsx         # Final report view
│   │   │
│   │   ├── components/
│   │   │   ├── ScanStatus.tsx     # Live pipeline progress
│   │   │   ├── FindingCard.tsx    # Single vulnerability card
│   │   │   ├── AIInsight.tsx      # AI explanation bubble
│   │   │   ├── TemplateViewer.tsx # Shows generated Nuclei YAML
│   │   │   └── ReconMap.tsx       # Visual subdomain/host map
│   │   │
│   │   └── hooks/
│   │       ├── useScanWebSocket.ts
│   │       └── useScanResults.ts
│   │
│   └── package.json
│
├── nuclei_templates/
│   ├── ai_generated/              # Templates made by AI
│   └── custom/                    # User-added templates
│
├── reports/                       # Output reports
├── docker-compose.yml
└── README.md
```

---

## AI Prompts

### 1. Recon Planner
```
You are a senior penetration tester planning recon for a target.

Target: {target}
Scan profile: {profile}  # e.g. stealth / aggressive / quick

Based on the target, decide:
1. Which subdomains tools to run (subfinder, amass, or both) and with what wordlists/flags
2. Whether to run a web crawler (katana) and crawl depth
3. Any passive recon sources to prioritize (e.g. crt.sh, wayback)

Respond ONLY as JSON:
{
  "tools": ["subfinder", "amass"],
  "subfinder_flags": ["-silent", "-recursive"],
  "amass_flags": ["-passive"],
  "run_katana": true,
  "katana_depth": 3,
  "rationale": "..."
}
```

### 2. Scan Strategist
```
You are a vulnerability assessment expert reviewing recon results.

Target: {target}
Live hosts: {hosts}
Detected technologies: {tech_fingerprints}
Open ports (if known): {ports}

Decide the scanning strategy:
1. Nmap scan intensity (quick/full/vuln-scripts) and which port ranges
2. Whether to run authenticated scans
3. High-priority attack surfaces to focus on

Respond ONLY as JSON:
{
  "nmap_profile": "full",
  "nmap_flags": ["-sV", "-sC", "-p-"],
  "priority_surfaces": ["login pages", "API endpoints", "file upload"],
  "run_authenticated": false,
  "rationale": "..."
}
```

### 3. Template Selector
```
You are a Nuclei expert selecting vulnerability templates.

Target technologies: {tech_stack}
Services detected: {services}
Interesting paths found: {paths}
Available template categories: {template_list}

Select the most relevant Nuclei templates for this target.
Prioritize by likelihood of finding real vulnerabilities.
Avoid templates irrelevant to the detected stack.

Respond ONLY as JSON:
{
  "selected_templates": [
    "cves/2024/CVE-2024-XXXX.yaml",
    "exposures/configs/...",
    "vulnerabilities/..."
  ],
  "excluded_categories": ["wordpress", "joomla"],
  "rationale": "..."
}
```

### 4. Template Generator
```
You are a Nuclei template author. Generate a valid Nuclei YAML template.

Vulnerability description: {vuln_description}
Target URL pattern: {url_pattern}
Evidence / behavior observed: {evidence}
Expected indicator of success: {success_indicator}

Write a complete, valid Nuclei v3 YAML template that tests for this vulnerability.
Use matchers appropriate to the evidence (status code, word, regex, dsl).
Include metadata (id, name, severity, tags).

Output ONLY valid YAML, no explanation.
```

### 5. Finding Triage
```
You are a senior security analyst reviewing vulnerability scanner output.

Raw findings:
{raw_findings}

For each finding:
1. Assign CVSS-style severity (critical/high/medium/low/info)
2. Determine if it's a true positive or likely false positive
3. Write a clear 2-sentence explanation for a non-technical stakeholder
4. Suggest one immediate remediation step
5. Flag duplicates

Respond ONLY as JSON array:
[
  {
    "id": "...",
    "severity": "high",
    "confidence": "confirmed",
    "summary": "...",
    "explanation": "...",
    "remediation": "...",
    "duplicate_of": null
  }
]
```

---

## Tech Stack

| Layer | Choice |
|---|---|
| Backend framework | FastAPI (Python) |
| Task runner | asyncio + background tasks (or Celery + Redis for scale) |
| Database | SQLite (dev) → PostgreSQL (prod) |
| ORM | SQLAlchemy |
| Frontend | React + TypeScript + Tailwind |
| Live updates | WebSocket |
| AI | OpenAI GPT-4o or Claude via API |
| Containerization | Docker + docker-compose |
| External tools | subfinder, amass, httpx, katana, nmap, nuclei |

---

## Key Implementation Notes

- **Tool wrappers** each inherit from `BaseTool`: they accept config, run the binary via `subprocess`, stream stdout line-by-line to the event bus, and return structured output.
- **Event bus** pushes real-time progress over WebSocket so the frontend shows a live pipeline view.
- **AI calls are async** — template selection and triage run in parallel with scanning where possible.
- **Generated templates** are saved to `nuclei_templates/ai_generated/` and immediately passed to Nuclei, so the AI can find vulns that have no existing template.
- **All findings stored in DB** — the frontend polls or receives via WebSocket, and the AI triage pass runs after Nuclei finishes.
