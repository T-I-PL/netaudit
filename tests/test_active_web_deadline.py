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


@pytest.mark.parametrize("module", ["fingerprint", "exposure"])
def test_address_deadline_ends_active_read(web_server, module, transport, monkeypatch):
    import time
    import netaudit_net as net

    release = threading.Event()
    monkeypatch.setattr(net, "WEB_IP_SECONDS", 0.4)
    base, seen = web_server({"/": lambda handler: release.wait(4)}, transport)
    hosts = {"one": {"ip": "127.0.0.1", "ports": []}}
    partial, log = [], []
    budget = net.WebBudget(log.append, lambda: partial.append(True))

    def endpoints(host):
        return [(80, [base]), (8080, [base + "/next"])]

    start = time.monotonic()
    try:
        if module == "fingerprint":
            fp.fingerprint_hosts(hosts, endpoints, workers=1, budget=budget)
        else:
            ex.check_hosts(hosts, {}, endpoints, lambda ip: False, workers=1, budget=budget)
        assert time.monotonic() - start < 2
        assert seen == ["/"] and partial == [True]
        assert len(log) == 1 and log[0].endswith("127.0.0.1")
    finally:
        release.set()
