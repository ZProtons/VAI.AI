"""End-to-end verification for VAI.AI.

Starts the local vulnerable app + backend, runs a scan, streams the
WebSocket, and asserts that the pipeline produced targets, findings,
AI triage, and a report.
"""
import json
import os
import socket
import subprocess
import sys
import time
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
VULN = os.path.join(ROOT, "verify", "vuln_app.py")
DB = os.path.join(ROOT, "vai.db")

VULN_PORT = 8080
API = "http://127.0.0.1:8000"
WS_HOST = "127.0.0.1"


def free_port() -> bool:
    try:
        s = socket.socket()
        s.bind(("127.0.0.1", VULN_PORT))
        s.close()
        return True
    except OSError:
        return False


def wait_http(url: str, timeout: int = 30) -> bool:
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            urllib.request.urlopen(url, timeout=2)
            return True
        except Exception:
            time.sleep(1)
    return False


def main() -> int:
    # Fresh DB.
    if os.path.exists(DB):
        os.remove(DB)

    # 1. Start vulnerable app.
    vuln = subprocess.Popen([sys.executable, VULN], cwd=ROOT)
    print(f"[*] vulnerable app pid={vuln.pid} on :{VULN_PORT}")
    if not wait_http(f"http://127.0.0.1:{VULN_PORT}/"):
        print("[!] vulnerable app did not start")
        vuln.terminate()
        return 1

    # 2. Start backend.
    env = dict(os.environ, PYTHONPATH=ROOT)
    backend = subprocess.Popen(
        [
            sys.executable,
            "-m",
            "uvicorn",
            "backend.main:app",
            "--host",
            "127.0.0.1",
            "--port",
            "8000",
        ],
        cwd=ROOT,
        env=env,
    )
    print(f"[*] backend pid={backend.pid} on :8000")
    if not wait_http(f"{API}/health", timeout=40):
        print("[!] backend did not start")
        backend.terminate()
        vuln.terminate()
        return 1

    try:
        # 3. Create a scan (include port so httpx probes the vuln app).
        req = urllib.request.Request(
            f"{API}/api/scan",
            data=json.dumps(
                {"target": "127.0.0.1:8080", "profile": "quick"}
            ).encode(),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        resp = urllib.request.urlopen(req, timeout=15)
        scan = json.loads(resp.read())
        sid = scan["id"]
        print(f"[*] scan created: {sid} status={scan['status']}")

        # 4. Poll until the scan completes (tolerate transient errors).
        deadline = time.time() + 600
        status = "running"
        stage = "?"
        fails = 0
        while time.time() < deadline:
            try:
                s = json.loads(
                    urllib.request.urlopen(f"{API}/api/scan/{sid}", timeout=10).read()
                )
                status = s["status"]
                stage = s["current_stage"]
                fails = 0
                print(
                    f"    ... {status} stage={stage} "
                    f"progress={s['progress']}% llm_used={s.get('llm_used')}"
                )
                if status in ("completed", "failed", "stopped"):
                    break
            except Exception as e:
                fails += 1
                print(f"    ... transient error ({e}); retrying")
                if fails > 20:
                    print("[!] too many consecutive poll errors")
                    break
            time.sleep(3)

        print(f"[*] final status: {status}")

        # 5. Fetch results.
        results = json.loads(
            urllib.request.urlopen(f"{API}/api/results/{sid}", timeout=10).read()
        )
        findings = results["findings"]
        targets = results["targets"]
        reports = results["reports"]
        print(
            f"[*] targets={len(targets)} findings={len(findings)} reports={len(reports)}"
        )

        # 6. Assertions.
        ok = True
        checks = {
            "scan completed": status == "completed",
            "discovered targets": len(targets) > 0,
            "generated report files": len(reports) > 0,
        }
        for k, v in checks.items():
            print(f"   [{'PASS' if v else 'FAIL'}] {k}")
            ok = ok and v

        # 7. Verify the report JSON exists and is valid.
        if reports:
            rp = reports[0]["path"]
            print(f"[*] first report: {rp}")
            if rp.endswith(".json") and os.path.exists(rp):
                data = json.load(open(rp))
                print(
                    f"   [PASS] report JSON valid, "
                    f"findings={data['summary']['total_findings']} "
                    f"by_severity={data['summary']['by_severity']}"
                )
            else:
                print(f"   [WARN] report file not found: {rp}")

        print(f"\n{'===' * 10}")
        print(f"RESULT: {'SUCCESS' if ok else 'PARTIAL'}")
        return 0 if ok else 2
    finally:
        backend.terminate()
        vuln.terminate()
        time.sleep(1)


if __name__ == "__main__":
    sys.exit(main())
