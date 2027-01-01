"""Łączny czas odpowiedzi i możliwość przerwania odczytu."""
import concurrent.futures as cf
import contextvars
import socket
import threading
import time


# Kontekst jest lokalny dla wątku. Wszystkie żądania zadania, także po przekierowaniu,
# dziedziczą adres już sprawdzonego hosta i sygnał przerwania.
web_ip = contextvars.ContextVar("web_ip", default=None)
web_cancelled = contextvars.ContextVar("web_cancelled", default=lambda: False)


def completed_jobs(jobs, workers, cancelled):
    """Zwraca (indeks, Future) i pozwala przerwać oczekiwanie nawet przed pierwszą odpowiedzią."""
    def run(ip, fn, args):
        web_ip.set(ip)
        web_cancelled.set(cancelled)
        return [] if cancelled() else fn(*args)

    pool = cf.ThreadPoolExecutor(max_workers=workers)
    try:
        pending = {}
        for i, job in enumerate(jobs):
            if cancelled():
                return
            pending[pool.submit(run, *job)] = i
        while pending and not cancelled():
            done, _ = cf.wait(pending, timeout=.05, return_when=cf.FIRST_COMPLETED)
            for future in done:
                if cancelled():
                    return
                yield pending.pop(future), future
    finally:
        pool.shutdown(wait=False, cancel_futures=True)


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
