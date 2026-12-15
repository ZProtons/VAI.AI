# VAI.AI — Verification harness

`vuln_app.py` is a small intentionally-vulnerable HTTP server used as a local,
offline scan target so the pipeline can be exercised end-to-end without
touching anything external. **Do not run it in production.**

## Known vulnerabilities

| Route | Issue |
|---|---|
| `/search?q=` | Reflected XSS (unsanitized input) |
| `/download?file=` | Path traversal / secret read |
| `/.env` | Sensitive file exposure |
| `/admin` | Verbose error disclosure |
| all routes | Missing security headers (CSP, X-Frame-Options, …) |

## Run the end-to-end check

```bash
cd /path/to/VAI.AI
python3 verify/verify.py
```

This will:
1. Start `vuln_app.py` on `:8080`.
2. Start the FastAPI backend on `:8000`.
3. Create a scan for `127.0.0.1` (quick profile).
4. Poll until it completes, then assert:
   - scan reached `completed`
   - targets were discovered
   - report files were generated
   - the JSON report is valid

## Manual

```bash
# Start the vulnerable target
python3 verify/vuln_app.py &

# Start the backend
uvicorn backend.main:app --port 8000

# Run a scan
curl -X POST http://127.0.0.1:8000/api/scan \
  -H "Content-Type: application/json" \
  -d '{"target":"127.0.0.1","profile":"quick"}'
```
