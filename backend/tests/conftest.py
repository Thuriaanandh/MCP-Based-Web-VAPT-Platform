"""Test fixtures including an in-process vulnerable-config local HTTP server."""

from __future__ import annotations

import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest


class _AuditTargetHandler(BaseHTTPRequestHandler):
    def log_message(self, format, *args):  # noqa: A002
        return

    def do_OPTIONS(self):  # noqa: N802
        self.send_response(200)
        self.send_header("Allow", "GET, POST, OPTIONS, TRACE, PUT")
        self.end_headers()

    def do_GET(self):  # noqa: N802
        origin = self.headers.get("Origin")
        if self.path == "/.env":
            body = b"APP_ENV=local\nDB_NAME=demo\n"
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.end_headers()
            self.wfile.write(body)
            return

        if self.path == "/login":
            body = b"""
            <html><body>
              <form method="POST" action="http://example.invalid/auth">
                <input type="text" name="user" />
                <input type="password" name="pass" />
              </form>
            </body></html>
            """
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.end_headers()
            self.wfile.write(body)
            return

        body = b"""
        <html>
          <head><title>Demo Target</title><script src="/static/jquery-3.5.1.min.js"></script></head>
          <body>
            <h1>Local Audit Target</h1>
            <a href="/login">Login</a>
            <form method="POST" action="/submit">
              <input type="text" name="note" />
            </form>
          </body>
        </html>
        """
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Server", "Apache/2.4.41")
        self.send_header("X-Powered-By", "Express")
        self.send_header("Set-Cookie", "sessionid=abc123; Path=/")
        if origin:
            self.send_header("Access-Control-Allow-Origin", origin)
            self.send_header("Access-Control-Allow-Credentials", "true")
        self.end_headers()
        self.wfile.write(body)


@pytest.fixture(scope="session")
def local_target_url() -> str:
    server = ThreadingHTTPServer(("127.0.0.1", 0), _AuditTargetHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{port}/"
    finally:
        server.shutdown()
        server.server_close()
