"""Łączne limity pracy i czasu odpowiedzi."""
from collections import Counter, defaultdict, deque
import concurrent.futures as cf
import contextvars
from functools import wraps
import socket
import threading
import time
from time import monotonic


web_ip = contextvars.ContextVar("web_ip", default=None)
web_cancelled = contextvars.ContextVar("web_cancelled", default=lambda: False)


# Terminy obejmują całą pracę na adresie, także po zmianie nazwy lub portu.
WEB_ENDPOINTS_PER_IP = 16
WEB_IP_SECONDS = 90
WEB_TOTAL_SECONDS = 600
PER_ADDRESS = 2
web_end = contextvars.ContextVar("web_end", default=None)


def web_timeout(timeout):
    end = web_end.get()
    return timeout if end is None else min(timeout, end - monotonic())


def web_stopped():
    return web_cancelled.get()() or web_timeout(1) <= 0


def bounded_web(fn):
    """Samodzielne wywołania też mają limit. Zagnieżdżenie go nie odnawia."""
    @wraps(fn)
    def wrapper(*args, **kwargs):
        if web_end.get() is not None:
            return fn(*args, **kwargs)
        token = web_end.set(monotonic() + WEB_IP_SECONDS)
        try:
            return fn(*args, **kwargs)
        finally:
            web_end.reset(token)
    return wrapper


class WebBudget:
    """Wspólny termin obu etapów WWW. Komunikaty wysyła tylko wątek skanu."""
    def __init__(self, log=None, on_incomplete=lambda: None, deadline=None):
        self.log = log
        self.on_incomplete = on_incomplete
        self.end = monotonic() + WEB_TOTAL_SECONDS
        if deadline is not None:
            self.end = min(self.end, deadline)
        self.reported = set()

    def skipped(self, message):
        if message not in self.reported:
            self.reported.add(message)
            self.on_incomplete()
            if self.log:
                self.log(message)

    def expired(self):
        if monotonic() < self.end:
            return False
        self.skipped("Osiągnięto łączny limit czasu testów WWW.")
        return True

    def endpoints(self, hosts, endpoints_fn, cancelled):
        counts = Counter()
        for key, host in hosts.items():
            if cancelled() or self.expired():
                return
            ip = host["ip"]
            for port, urls in endpoints_fn(host):
                if cancelled() or self.expired():
                    return
                if counts[ip] >= WEB_ENDPOINTS_PER_IP:
                    self.skipped("Osiągnięto limit liczby testowanych stron WWW dla adresu: " + ip)
                    break
                counts[ip] += 1
                yield key, port, urls


def completed_jobs(jobs, workers, cancelled, budget):
    """Do dwóch zadań na IP, najwyżej workers aktywnych Future. Adresy obsługujemy na zmianę."""
    def run(ip, end, fn, args):
        web_ip.set(ip)
        web_end.set(end)
        web_cancelled.set(cancelled)
        return [] if web_stopped() else fn(*args)

    queues = defaultdict(deque)
    for i, (ip, fn, args) in enumerate(jobs):
        queues[ip].append((i, fn, args))
    ready = deque(queues)
    pending, ends, active = {}, {}, Counter()

    def expired(ip):
        if monotonic() < ends[ip]:
            return False
        queues[ip].clear()
        if not budget.expired():
            budget.skipped("Osiągnięto limit czasu testów WWW dla adresu: " + ip)
        return True

    pool = cf.ThreadPoolExecutor(max_workers=workers)
    try:
        while ready or pending:
            if cancelled() or budget.expired():
                return
            while ready and len(pending) < workers:
                if cancelled() or budget.expired():
                    return
                ip = ready.popleft()
                end = ends.setdefault(ip, min(budget.end, monotonic() + WEB_IP_SECONDS))
                if expired(ip) or not queues[ip]:
                    continue
                i, fn, args = queues[ip].popleft()
                pending[pool.submit(run, ip, end, fn, args)] = (i, ip)
                active[ip] += 1
                if active[ip] < PER_ADDRESS and queues[ip]:
                    ready.append(ip)
            if not pending:
                break
            done, _ = cf.wait(pending, timeout=.05, return_when=cf.FIRST_COMPLETED)
            for future in done:
                if cancelled():
                    return
                i, ip = pending.pop(future)
                if not expired(ip) and active[ip] == PER_ADDRESS and queues[ip]:
                    ready.append(ip)
                active[ip] -= 1
                yield i, future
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
