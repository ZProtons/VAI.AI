"""Intentionally vulnerable web app for VAI.AI verification.

DO NOT run in production. This is a local test target so the pipeline can be
exercised end-to-end without scanning anything external.

Known issues:
  - Reflected XSS via /search?q=
  - Path traversal via /download?file=
  - Missing security headers
  - Verbose error disclosure via /admin
"""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import urllib.parse
import re

PORT = 8080

XSS = '<script>document.location="http://localhost:8080/pwned?x="+document.cookie</script>'


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, body, status=200, ct="text/html"):
        data = body.encode() if isinstance(body, str) else body
        self.send_response(status)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        # NOTE: no X-Content-Type-Options, X-Frame-Options, CSP, or
        # X-XSS-Protection headers on purpose.
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        path = self.path
        parsed = urllib.parse.urlparse(path)
        q = urllib.parse.parse_qs(parsed.query)

        if parsed.path == "/":
            self._send(
                f"""<html><head><title>Test App</title></head>
<body><h1>Local Test Application</h1>
<p>Version: TestApp/1.0 (Python)</p>
<p><a href="/search?q=x">Search</a> | <a href="/admin">Admin</a></p>
</body></html>"""
            )
        elif parsed.path == "/search":
            term = q.get("q", [""])[0]
            # REFLECTED XSS — unsanitized.
            self._send(
                f"""<html><body><h1>Search results for {term}</h1>
<ul>{''.join(f'<li>{term} item {i}</li>' for i in range(3))}</ul>
<p>Powered by TestApp/1.0</p></body></html>"""
            )
        elif parsed.path == "/download":
            fname = q.get("file", [""])[0]
            # PATH TRAVERSAL — no sanitization.
            if ".." in fname or fname.startswith("/") or re.match(r"^[A-Za-z]:\\", fname):
                self._send("Path traversal blocked (too easy).", 403)
            data = f"SECRET_FLAG_{fname}_{PORT}"
            self._send(data, ct="application/octet-stream")
        elif parsed.path == "/admin":
            # ERROR DISCLOSURE — leaks stack / internal details.
            self._send(
                "<html><body><h1>500 Internal Server Error</h1>"
                "<pre>Traceback: /app/admin.py line 12 in login\n"
                "  db_password = os.environ['DB_PASSWORD']\n"
                "OSError: [Errno 2] No such file</pre></body></html>",
                500,
            )
        elif parsed.path == "/.env":
            # EXPOSURE — a readable .env.
            self._send(
                "DB_PASSWORD=hunter2\nSECRET=abc123\n", status=200, ct="text/plain"
            )
        else:
            self._send("<html><body><h1>404 Not Found</h1></body></html>", 404)


def main():
    srv = ThreadingHTTPServer(("0.0.0.0", PORT), Handler)
    print(f"Vulnerable test app on http://localhost:{PORT}")
    srv.serve_forever()


if __name__ == "__main__":
    main()
