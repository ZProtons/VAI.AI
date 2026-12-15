"""Report generation — JSON + HTML artifacts for a completed scan."""
from __future__ import annotations

import json
import os
from datetime import datetime, timezone

from ..config import get_settings
from ..database import Finding, Report, Scan, Target, async_session

_settings = get_settings()


def _sev_rank(sev: str) -> int:
    return {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}.get((sev or "").lower(), 0)


async def generate_report(scan_id: str) -> dict:
    """Generate JSON + HTML reports for a scan. Returns a metadata dict."""
    async with async_session() as db:
        scan = await db.get(Scan, scan_id)
        if not scan:
            raise ValueError(f"scan {scan_id} not found")
        findings = list((await db.execute(Finding.__table__.select().where(Finding.scan_id == scan_id))).mappings())
        targets = list((await db.execute(Target.__table__.select().where(Target.scan_id == scan_id))).mappings())
        reports_dir = _settings.reports_path
        os.makedirs(reports_dir, exist_ok=True)
        ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        base = f"{scan_id}_{ts}"

        # --- JSON ---
        json_path = os.path.join(reports_dir, f"{base}.json")
        data = {
            "scan": scan.to_dict(),
            "summary": {
                "total_findings": len(findings),
                "by_severity": _by_severity(findings),
                "targets": len(targets),
            },
            "targets": [dict(t) for t in targets],
            "findings": [dict(f) for f in findings],
        }
        with open(json_path, "w") as fh:
            json.dump(data, fh, indent=2, default=str)

        # --- HTML ---
        html_path = os.path.join(reports_dir, f"{base}.html")
        html = _render_html(data)
        with open(html_path, "w") as fh:
            fh.write(html)

        db.add(Report(scan_id=scan_id, kind="json", path=json_path))
        db.add(Report(scan_id=scan_id, kind="html", path=html_path))
        await db.commit()

    return {
        "json": json_path,
        "html": html_path,
        "total_findings": len(findings),
        "by_severity": _by_severity(findings),
    }


def _by_severity(findings: list[dict]) -> dict:
    out = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    for f in findings:
        sev = (f.get("ai_severity") or f.get("severity") or "info").lower()
        out[sev] = out.get(sev, 0) + 1
    return out


def _render_html(data: dict) -> str:
    sev_colors = {
        "critical": "#b91c1c",
        "high": "#ea580c",
        "medium": "#d97706",
        "low": "#2563eb",
        "info": "#6b7280",
    }
    rows = []
    for f in sorted(data["findings"], key=lambda x: _sev_rank(x.get("ai_severity") or x.get("severity")), reverse=True):
        sev = f.get("ai_severity") or f.get("severity") or "info"
        color = sev_colors.get(sev, "#6b7280")
        dup = " (duplicate)" if f.get("duplicate_of") else ""
        summary = f.get("summary") or f.get("template_name") or f.get("template_id")
        expl = f.get("explanation") or f.get("description") or ""
        rem = f.get("remediation") or ""
        tgt = f.get("target", "")
        rows.append(
            f"""<tr>
      <td><span class="badge" style="background:{color}">{sev}</span>{dup}</td>
      <td><strong>{_esc(summary)}</strong><br><small>{_esc(tgt)}</small></td>
      <td>{_esc(expl)}</td>
      <td>{_esc(rem)}</td>
    </tr>"""
        )
    summary = data["summary"]
    by_sev = summary.get("by_severity", {})
    sev_chips = " ".join(
        f'<span class="chip" style="background:{sev_colors.get(k, "#6b7280")}">{k} {v}</span>'
        for k, v in by_sev.items()
    )
    return f"""<!doctype html>
<html><head><meta charset="utf-8"><title>VAI.AI Report — {data['scan']['target']}</title>
<style>
  body{{font-family:system-ui,sans-serif;margin:0;background:#0b1020;color:#e5e7eb}}
  .wrap{{max-width:1000px;margin:0 auto;padding:32px}}
  h1{{font-size:22px;margin:0 0 4px}} .sub{{color:#9ca3af;font-size:13px;margin-bottom:24px}}
  .chips{{margin:16px 0}} .chip{{color:#fff;padding:4px 10px;border-radius:12px;font-size:12px;font-weight:600;margin-right:6px;display:inline-block}}
  table{{width:100%;border-collapse:collapse}} th,td{{text-align:left;padding:10px 12px;border-bottom:1px solid #1f2937;vertical-align:top;font-size:14px}}
  th{{color:#9ca3af;font-size:11px;text-transform:uppercase;letter-spacing:.05em}}
  .badge{{color:#fff;padding:2px 8px;border-radius:6px;font-size:11px;font-weight:700}}
  small{{color:#9ca3af}} .meta{{color:#9ca3af;font-size:13px}}
</style></head>
<body><div class="wrap">
  <h1>VAI.AI — Vulnerability Report</h1>
  <div class="sub">Target: <strong>{_esc(data['scan']['target'])}</strong> &middot; Status: {_esc(data['scan']['status'])} &middot; LLM used: {data['scan']['llm_used']}</div>
  <div class="chips">{sev_chips}</div>
  <p class="meta">{summary['total_findings']} findings &middot; {summary['targets']} targets &middot; generated {ts_now()}</p>
  <table><thead><tr><th>Severity</th><th>Finding</th><th>Explanation</th><th>Remediation</th></tr></thead>
  <tbody>{''.join(rows) or '<tr><td colspan="4">No findings.</td></tr>'}</tbody></table>
</div></body></html>"""


def ts_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _esc(text: object) -> str:
    return (
        str(text)
        .replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
    )
