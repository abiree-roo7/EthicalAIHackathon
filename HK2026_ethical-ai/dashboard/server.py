"""Loopback-only browser UI and same-origin proxy for the local API."""
import json
import re
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import Request, urlopen

ROOT = Path(__file__).resolve().parent
BACKEND = "http://127.0.0.1:19443"
ASSETS = {"/": ("index.html", "text/html"), "/app.js": ("app.js", "text/javascript"),
          "/style.css": ("style.css", "text/css")}
ROUTES = {
    "GET": {"/health", "/storage/status", "/integrity/status", "/forensics/search", "/audit/access"},
    "POST": {"/ingest/batch", "/integrity/verify"},
}
CREDENTIAL_HEADERS = {"Authorization", "X-HK-Role", "X-HK-Case-ID", "X-HK-Reason",
                      "X-HK-Approval-A", "X-HK-Approval-B"}
SUBJECT = re.compile(r"/privacy/(erase|status)/[^/]{1,384}")


class Dashboard(BaseHTTPRequestHandler):
    def do_GET(self):
        self.handle_request()

    def do_POST(self):
        self.handle_request()

    def respond(self, status, content_type, body):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'; base-uri 'none'")
        self.end_headers()
        self.wfile.write(body)

    def error(self, status, detail):
        self.respond(status, "application/json", json.dumps({"detail": detail}).encode())

    def handle_request(self):
        host = self.headers.get("Host")
        if host not in {"127.0.0.1:19444", "localhost:19444"}:
            return self.error(403, "Open the dashboard from localhost:19444.")
        url = urlsplit(self.path)
        if self.command == "GET" and url.path in ASSETS:
            name, content_type = ASSETS[url.path]
            return self.respond(200, content_type, (ROOT / name).read_bytes())
        if not url.path.startswith("/api/"):
            return self.error(404, "Unknown route.")
        path = url.path[4:]
        subject = SUBJECT.fullmatch(path)
        if path not in ROUTES[self.command] and not (
            subject and (self.command, subject[1]) in {("GET", "status"), ("POST", "erase")}
        ):
            return self.error(404, "Unknown API route.")
        if self.command == "POST" and self.headers.get("Origin") != f"http://{host}":
            return self.error(403, "Submit actions from the dashboard.")
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            return self.error(400, "Invalid request size.")
        if not 0 <= length <= 20 * 1024 * 1024:
            return self.error(413, "Batch exceeds the size limit.")
        headers = {name: self.headers[name] for name in CREDENTIAL_HEADERS if name in self.headers}
        if self.command == "POST":
            headers["Content-Type"] = "application/json"
        upstream = Request(BACKEND + path + (f"?{url.query}" if url.query else ""),
                           data=self.rfile.read(length) if self.command == "POST" else None,
                           headers=headers, method=self.command)
        try:
            with urlopen(upstream, timeout=30) as response:
                self.respond(response.status, "application/json", response.read())
        except HTTPError as error:
            self.respond(error.code, "application/json", error.read())
        except (URLError, TimeoutError):
            self.error(502, "The backend is unavailable. Check port 19443.")

    def log_message(self, *_):
        pass


if __name__ == "__main__":
    print("Chronique de confiance dashboard at http://127.0.0.1:19444", flush=True)
    ThreadingHTTPServer(("127.0.0.1", 19444), Dashboard).serve_forever()
