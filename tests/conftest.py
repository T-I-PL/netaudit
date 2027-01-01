"""Shared test setup: the modules are flat files in the repository root (no package yet)."""
import os
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FIXTURES = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fixtures")
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)


@pytest.fixture
def slow_service(monkeypatch, request, tmp_path):
    """Local only. Send partial headers or data until the client stops reading."""
    monkeypatch.setenv("no_proxy", "127.0.0.1")
    started = threading.Event()
    release = threading.Event()

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            if self.path.startswith("/ok"):
                self.send_response(200)
                self.send_header("Content-Length", "2")
                self.end_headers()
                self.wfile.write(b"{}")
                return
            self.send_response(200)
            self.send_header("Content-Length", "64")
            if not self.path.startswith("/headers"):
                self.end_headers()
            else:
                self.flush_headers()
            started.set()
            try:
                for _ in range(64):
                    if release.wait(0.035):
                        break
                    self.wfile.write(b" ")
            except OSError:
                pass

        def log_message(self, *args):
            pass

    with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as srv:
        scheme = getattr(request, "param", "http")
        if scheme == "https":
            import shutil
            import ssl
            import subprocess

            openssl = shutil.which("openssl")
            if not openssl:
                pytest.skip("local HTTPS test needs openssl")
            key, cert = tmp_path / "key", tmp_path / "cert"
            subprocess.run([openssl, "req", "-x509", "-nodes", "-newkey", "rsa:2048", "-keyout", key,
                            "-out", cert, "-days", "1", "-subj", "/CN=localhost",
                            "-addext", "subjectAltName=IP:127.0.0.1"],
                           check=True, capture_output=True, timeout=15)
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.minimum_version = ssl.TLSVersion.TLSv1_2
            ctx.load_cert_chain(cert, key)
            srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
            monkeypatch.setenv("SSL_CERT_FILE", str(cert))
        thread = threading.Thread(target=srv.serve_forever, args=(.02,), daemon=True)
        thread.start()
        try:
            yield f"{scheme}://127.0.0.1:{srv.server_port}", started
        finally:
            release.set()
            srv.shutdown()
            thread.join(2)
