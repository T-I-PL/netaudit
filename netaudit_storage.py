"""Prywatny zapis i odczyt danych aplikacji bez podążania za dowiązaniami."""
from contextlib import contextmanager
import os
import stat


def _secure(fd, mode):
    info = os.fstat(fd)
    if info.st_uid != os.geteuid():
        raise PermissionError("Nieprawidłowy właściciel danych")
    if stat.S_IMODE(info.st_mode) != mode:
        os.fchmod(fd, mode)
        if stat.S_IMODE(os.fstat(fd).st_mode) != mode:
            raise PermissionError("Nie można ustawić prywatnych uprawnień")


@contextmanager
def directory(path, private=True, create=True):
    """Walk without following links. Only change permissions on dedicated directories."""
    parts = os.path.abspath(path).split(os.sep)
    if private and not any(parts):
        raise ValueError("Niepoprawny katalog danych")
    flags = os.O_DIRECTORY | os.O_NOFOLLOW
    search = getattr(os, "O_PATH", os.O_RDONLY)
    fd = os.open(os.sep, flags | search)
    try:
        for i, part in enumerate(parts):
            if not part:
                continue
            mode = flags | (os.O_RDONLY if i == len(parts) - 1 else search)
            try:
                child = os.open(part, mode, dir_fd=fd)
            except FileNotFoundError:
                if not create:
                    raise
                try:
                    os.mkdir(part, mode=0o700, dir_fd=fd)
                except FileExistsError:
                    pass
                child = os.open(part, mode, dir_fd=fd)
            os.close(fd)
            fd = child
        if private:
            _secure(fd, 0o700)
        yield fd
    finally:
        os.close(fd)


def private_dir(path):
    with directory(path):
        pass


@contextmanager
def reader(parent_fd, name):
    """Reject links, devices and FIFOs in imported history. Repair older permissions."""
    if name in ("", ".", "..") or os.path.basename(name) != name:
        raise ValueError("Niepoprawna nazwa pliku")
    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent_fd)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            raise PermissionError("Niepoprawny plik danych")
        _secure(fd, 0o600)
        with os.fdopen(fd, encoding="utf-8", closefd=False) as fh:
            yield fh
    finally:
        os.close(fd)


@contextmanager
def read_private(path):
    """Read an existing artifact inside a dedicated NetAudit directory."""
    parent, name = os.path.split(path)
    with directory(parent, create=False) as fd, reader(fd, name) as fh:
        yield fh
