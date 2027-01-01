"""Prywatny zapis i odczyt danych aplikacji bez podążania za dowiązaniami."""
from contextlib import contextmanager
import os
import secrets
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
def writer(path, private_parent=True):
    """Use a fresh 0600 inode even for rewrites. Never open an existing link for writing."""
    parent, name = os.path.split(path)
    if name in ("", ".", ".."):
        raise ValueError("Niepoprawna nazwa pliku")
    with directory(parent or ".", private=private_parent) as fd:
        tmp = ".netaudit-" + secrets.token_hex(16)
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
        file_fd = os.open(tmp, flags, 0o600, dir_fd=fd)
        try:
            with os.fdopen(file_fd, "w", encoding="utf-8") as fh:
                _secure(fh.fileno(), 0o600)
                yield fh
            os.replace(tmp, name, src_dir_fd=fd, dst_dir_fd=fd)
        except BaseException:
            try:
                os.unlink(tmp, dir_fd=fd)
            except FileNotFoundError:
                pass
            raise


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


def secure_tree(root, depth=0, suffixes=()):
    """Migrate older artifacts, without following links or changing unrelated files."""
    with directory(root) as fd:
        for name in os.listdir(fd):
            try:
                info = os.stat(name, dir_fd=fd, follow_symlinks=False)
                if info.st_uid != os.geteuid():
                    continue
                if stat.S_ISDIR(info.st_mode) and depth > 0:
                    secure_tree(os.path.join(root, name), depth - 1, suffixes)
                elif (stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and stat.S_IMODE(info.st_mode) != 0o600
                      and (not suffixes or name.endswith(suffixes))):
                    with reader(fd, name):
                        pass
            except FileNotFoundError:
                continue


def latest_link(parent, name, target):
    """Replace the directory entry atomically, never remove an existing directory."""
    if name not in ("latest", "ostatni") or os.path.basename(target) != target or target in ("", ".", ".."):
        raise ValueError("Niepoprawna nazwa pliku")
    with directory(parent) as fd:
        tmp = ".netaudit-" + secrets.token_hex(16)
        os.symlink(target, tmp, dir_fd=fd)
        try:
            os.replace(tmp, name, src_dir_fd=fd, dst_dir_fd=fd)
        except BaseException:
            os.unlink(tmp, dir_fd=fd)
            raise
