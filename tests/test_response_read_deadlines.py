"""Only loopback servers and in-memory responses."""
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

import netaudit_exposure as ex
import netaudit_fingerprint as fp


@pytest.fixture(scope="module", params=[False, True], ids=["http", "https"])
def transport(request, tmp_path_factory):
    import shutil
    import ssl
    import subprocess

    if not request.param:
        return None
    openssl = shutil.which("openssl")
    if not openssl:
        pytest.skip("local HTTPS test needs openssl")
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    folder = tmp_path_factory.mktemp("tls")
    key, cert = folder / "key", folder / "cert"
    subprocess.run([openssl, "req", "-x509", "-nodes", "-newkey", "rsa:2048", "-keyout", key,
                    "-out", cert, "-days", "1", "-subj", "/CN=app.example.com"],
                   check=True, capture_output=True, timeout=15)
    tls.load_cert_chain(cert, key)
    return tls


@pytest.fixture
def web_server(monkeypatch):
    monkeypatch.setenv("no_proxy", "127.0.0.1")
    servers = []

    def start(routes, tls=None):
        seen = []

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                seen.append(self.path)
                response = routes.get(self.path, (404, {}, b""))
                if callable(response):
                    response(self)
                    return
                status, headers, body = response
                self.send_response(status)
                for k, v in headers.items():
                    self.send_header(k, v)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args):
                pass

        srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        if tls:
            srv.socket = tls.wrap_socket(srv.socket, server_side=True)
        servers.append(srv)
        threading.Thread(target=srv.serve_forever, args=(.02,), daemon=True).start()
        scheme = "https" if tls else "http"
        return f"{scheme}://127.0.0.1:{srv.server_port}", seen

    yield start
    for srv in servers:
        srv.shutdown()
        srv.server_close()


@pytest.mark.parametrize("fetch", [fp.fetch, ex.raw])
@pytest.mark.parametrize("phase", ["headers", "body", "error", "chunked"])
def test_elapsed_timeout_covers_whole_response(fetch, phase, web_server, transport):
    import time

    def slow(handler):
        start = b"HTTP/1.1 200 OK\r\n"
        if phase == "error":
            start = b"HTTP/1.1 404 Not Found\r\n"
        if phase == "chunked":
            start += b"Transfer-Encoding: chunked\r\n\r\n"
        elif phase != "headers":
            start += b"Content-Length: 40\r\n\r\n"
        try:
            handler.wfile.write(start)
            for _ in range(40):
                handler.wfile.write(b"x")
                time.sleep(.04)
        except OSError:
            pass

    base, _ = web_server({"/": slow}, transport)
    start = time.monotonic()
    assert fetch(base, timeout=.2) is None
    assert time.monotonic() - start < 1


@pytest.mark.parametrize("module", ["fingerprint", "exposure"])
def test_cancel_before_first_response(web_server, module, transport):
    import time
    arrived = threading.Event()
    release = threading.Event()

    def hold(handler):
        arrived.set()
        release.wait(3)

    base, seen = web_server({"/": hold}, transport)
    hosts = {"one": {"ip": "127.0.0.1", "ports": []}}
    endpoints = lambda h: [(80, [base])]  # noqa: E731
    start = time.monotonic()
    try:
        if module == "fingerprint":
            fp.fingerprint_hosts(hosts, endpoints, cancelled=arrived.is_set)
        else:
            ex.check_hosts(hosts, {}, endpoints, lambda ip: False, cancelled=arrived.is_set)
        assert arrived.is_set() and time.monotonic() - start < 1.5
        assert seen == ["/"]
    finally:
        release.set()
