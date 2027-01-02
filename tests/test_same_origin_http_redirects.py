import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

import netaudit_fingerprint as fp


@pytest.fixture
def web_server(monkeypatch):
    monkeypatch.setenv("no_proxy", "127.0.0.1")
    servers = []

    def start(routes):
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
        servers.append(srv)
        threading.Thread(target=srv.serve_forever, args=(.02,), daemon=True).start()
        return f"http://127.0.0.1:{srv.server_port}", seen

    yield start
    for srv in servers:
        srv.shutdown()
        srv.server_close()


def test_redirect_within_the_same_origin(web_server):
    other, outside = web_server({"/": (200, {}, b"outside")})
    base, seen = web_server({
        "/start": (302, {"Location": "next"}, b""),
        "/next": (200, {}, b"local"),
        "/stop": (307, {"Location": other + "/"}, b""),
    })
    assert fp.fetch(base + "/start")["body"] == "local"
    assert fp.fetch(base + "/stop")["status"] == 307
    assert seen == ["/start", "/next", "/stop"] and not outside


def test_redirect_depth_and_scheme(web_server):
    base, seen = web_server({"/": (302, {"Location": "/"}, b"")})
    assert fp.fetch(base)["status"] == 302         # the last redirect, so the other checks of the page still run
    assert len(seen) == 6
    assert fp.fetch("file:///example.html") is None
    assert fp._local_url("https://example.com", "http://example.com/") is None
    assert fp._local_url("https://example.com", "https://example.com:443/") == "https://example.com/"
