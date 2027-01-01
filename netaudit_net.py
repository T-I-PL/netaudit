"""Limit czasu i przerwanie odczytu z usługi danych."""
from contextlib import contextmanager
import socket
import threading
import time
import urllib.request


class Deadline:
    """Jeden budżet na nagłówki, fragmenty chunked i wielowierszowe SMTP.

    Timeout gniazda odnawia się przy każdym recv. Wątek pomocniczy przerywa także
    trwający odczyt buforowany, bez względu na tempo napływania pojedynczych bajtów.
    """
    def __init__(self, timeout, cancelled):
        self.end = time.monotonic() + timeout
        self.cancelled = cancelled
        self.done = threading.Event()
        self.sock = None

    def remaining(self):
        left = self.end - time.monotonic()
        if left <= 0 or self.cancelled():
            raise TimeoutError()
        return left

    def watch(self, sock):
        self.sock = sock
        self.remaining()

    def _interrupt(self):
        try:
            while not self.done.wait(min(.05, self.remaining())):
                pass
        except TimeoutError:
            if self.sock is not None:
                try:
                    self.sock.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass

    def __enter__(self):
        self.remaining()
        threading.Thread(target=self._interrupt, daemon=True).start()
        return self

    def __exit__(self, *exc):
        self.done.set()


def _open_service(request, deadline):
    """Lokalny opener zachowuje ustawienia proxy i weryfikację TLS biblioteki urllib."""
    class TimedOpen:
        def do_open(self, http_class, req, **kwargs):
            class Connection(http_class):
                def _tunnel(self):
                    deadline.watch(self.sock)
                    return super()._tunnel()

                def connect(self):
                    super().connect()
                    # Obserwacja zaczyna się przed getresponse(), obejmuje też nagłówki.
                    deadline.watch(self.sock)

            req.timeout = deadline.remaining()
            return super().do_open(Connection, req, **kwargs)

    class HTTP(TimedOpen, urllib.request.HTTPHandler):
        pass

    class HTTPS(TimedOpen, urllib.request.HTTPSHandler):
        pass

    opener = urllib.request.build_opener(HTTP, HTTPS)
    return opener.open(request, timeout=deadline.remaining())


@contextmanager
def service_response(request, timeout, cancelled, opener=None):
    """Jeden limit na odpowiedź z usługi danych, w tym przekierowania i odczyt treści."""
    with Deadline(timeout, cancelled) as deadline:
        try:
            response = (_open_service(request, deadline=deadline) if opener is None
                        else opener(request, timeout=deadline.remaining()))
            with response as stream:
                deadline.remaining()
                yield stream
                # Po shutdown() odczyt może zwrócić częściową treść lub EOF.
                deadline.remaining()
        except Exception:
            deadline.remaining()
            raise
