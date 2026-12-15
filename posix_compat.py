"""Windows compatibility shim for the Profile Delegate plugin.

The upstream plugin targets POSIX (Linux/macOS/WSL) and hard-depends on APIs
Windows lacks: ``termios``, ``tty``, ``fcntl.flock``, ``os.getuid``,
``os.fchmod``, ``os.O_NOFOLLOW``, ``os.killpg``.

Importing this module installs drop-in replacements so the plugin can load and
run on Windows. It must be imported BEFORE ``core``/``spectator``/``cli``.

HONEST SECURITY NOTE — the following guarantees are REDUCED on Windows:

* ``os.getuid()`` -> a stable per-process pseudo-uid (1000). Ownership checks
  that compare ``st_uid`` against the current uid become self-consistent and
  therefore effectively always pass. They no longer prove "my file".
* ``os.fchmod()`` -> no-op. NTFS ACLs are not chmod-style; the 0o600 bits the
  plugin sets are not enforced.
* ``os.O_NOFOLLOW`` -> 0. The kernel-level symlink refusal is LOST; symlink
  attacks on run/artifact paths are no longer blocked at open() time.
* ``fcntl.flock`` -> ``msvcrt.locking`` byte-range lock. Exclusive locking
  works, but it is advisory and per-byte-range, not the same primitive.
* ``termios``/``tty`` -> no interactive raw-mode console support. The
  spectator's TTY branch is disabled (``TTY_SUPPORTED`` is False) because
  Windows ``select`` cannot wait on console handles, so ``--output-mode tty``
  degrades to plain streaming output.

Profiles remain context boundaries, not security sandboxes; on Windows that is
more true, not less.
"""

from __future__ import annotations

import contextlib
import os
import sys
import types
from typing import Any

IS_WINDOWS = os.name == "nt"

#: Windows ``select`` only accepts sockets, so the spectator's interactive TTY
#: branch (which selects on a console fd) cannot work. Callers must degrade.
TTY_SUPPORTED = not IS_WINDOWS


def _install_os_shims() -> None:
    """Fill in the POSIX ``os`` attributes the plugin calls unconditionally."""
    if not hasattr(os, "getuid"):
        def getuid() -> int:
            """Windows has no uid. CPython's Windows ``os.stat()`` reports
            ``st_uid == 0`` for every file, so return 0 so the plugin's
            ``st_uid != os.getuid()`` ownership checks stay self-consistent
            instead of failing every path. They no longer prove ownership."""
            return 0
        os.getuid = getuid  # type: ignore[attr-defined]

    if not hasattr(os, "geteuid"):
        os.geteuid = os.getuid  # type: ignore[attr-defined]

    if not hasattr(os, "fchmod"):
        def fchmod(fd: int, mode: int) -> None:
            return None  # NTFS has no chmod bits to enforce
        os.fchmod = fchmod  # type: ignore[attr-defined]

    if not hasattr(os, "O_NOFOLLOW"):
        os.O_NOFOLLOW = 0  # type: ignore[attr-defined]

    if not hasattr(os, "killpg"):
        def killpg(pgid: int, sig: int) -> None:
            """Emulate ``killpg`` with a single-PID kill.

            Windows has no process groups for ``kill``; ``os.kill`` maps
            SIGTERM onto TerminateProcess and signal 0 onto an existence
            probe. Translate the resulting OSError into ProcessLookupError so
            the plugin's existing ``except ProcessLookupError`` handling works.
            """
            import signal as _signal
            try:
                os.kill(pgid, sig)
            except OSError as exc:
                if getattr(exc, "winerror", None) == 87 or isinstance(exc, ProcessLookupError):
                    # 87 == ERROR_INVALID_PARAMETER: no such process
                    raise ProcessLookupError(pgid) from None
                raise
            except Exception:
                raise
            del _signal
        os.killpg = killpg  # type: ignore[attr-defined]


def _build_fcntl() -> types.ModuleType:
    """Minimal ``fcntl`` exposing flock/LOCK_EX/LOCK_UN over ``msvcrt``."""
    module = types.ModuleType("fcntl")
    module.LOCK_EX = 2  # type: ignore[attr-defined]
    module.LOCK_SH = 1  # type: ignore[attr-defined]
    module.LOCK_UN = 8  # type: ignore[attr-defined]
    module.LOCK_NB = 4  # type: ignore[attr-defined]

    def _as_fd(fd: Any) -> int:
        """Coerce to an int fd.

        POSIX ``fcntl.flock`` accepts EITHER an int fd OR any object with
        ``.fileno()``. Hermes' own core passes an open file object
        (``cron/scheduler.py: fcntl.flock(lock_fd, ...)``), so accepting only
        ints made every cron tick die with
        ``TypeError: '_io.TextIOWrapper' object cannot be interpreted as an integer``.
        Mirror the real signature.
        """
        if isinstance(fd, int):
            return fd
        fileno = getattr(fd, "fileno", None)
        if callable(fileno):
            return int(fileno())
        raise TypeError(f"flock() argument must be an int or an object with fileno(), not {type(fd).__name__}")

    def flock(fd: Any, operation: int) -> None:
        import msvcrt
        import time as _time

        try:
            handle = _as_fd(fd)
        except (ValueError, OSError):
            # A closed file object: nothing to lock, and POSIX would EBADF.
            raise OSError("flock on a closed file") from None

        try:
            if operation & module.LOCK_UN:  # type: ignore[attr-defined]
                with contextlib.suppress(OSError):
                    os.lseek(handle, 0, os.SEEK_SET)
                    msvcrt.locking(handle, msvcrt.LK_UNLCK, 1)
                return
            nonblocking = bool(operation & module.LOCK_NB)  # type: ignore[attr-defined]
            while True:
                try:
                    os.lseek(handle, 0, os.SEEK_SET)
                    msvcrt.locking(handle, msvcrt.LK_NBLCK, 1)
                    return
                except OSError:
                    if nonblocking:
                        raise
                    _time.sleep(0.02)
        except ImportError:  # pragma: no cover - msvcrt always present on nt
            return

    def _unavailable(name: str):
        def _raise(*_args, **_kwargs):
            raise OSError(f"fcntl.{name} is not implemented by the Windows compatibility shim")
        return _raise

    module.flock = flock  # type: ignore[attr-defined]
    # Present-but-honest: callers that probe for these get a clear OSError
    # instead of an AttributeError that looks like a broken install.
    for _name in ("fcntl", "ioctl", "lockf"):
        setattr(module, _name, _unavailable(_name))
    return module


def _build_termios() -> types.ModuleType:
    """``termios`` surface that reports unsupported instead of crashing."""
    module = types.ModuleType("termios")
    module.TCSADRAIN = 1  # type: ignore[attr-defined]
    module.TCSAFLUSH = 2  # type: ignore[attr-defined]
    module.TCSANOW = 0  # type: ignore[attr-defined]
    module.error = OSError  # type: ignore[attr-defined]

    def _unsupported(*_args, **_kwargs):
        raise module.error(  # type: ignore[attr-defined]
            "termios is unavailable on Windows; interactive TTY mode is disabled"
        )

    module.tcgetattr = _unsupported  # type: ignore[attr-defined]
    module.tcsetattr = _unsupported  # type: ignore[attr-defined]
    return module


def _build_tty() -> types.ModuleType:
    module = types.ModuleType("tty")

    def _unsupported(*_args, **_kwargs):
        raise OSError("tty is unavailable on Windows; interactive TTY mode is disabled")

    module.setcbreak = _unsupported  # type: ignore[attr-defined]
    module.setraw = _unsupported  # type: ignore[attr-defined]
    return module


def install() -> None:
    """Install every shim. Idempotent."""
    if not IS_WINDOWS:
        return
    _install_os_shims()
    for name, builder in (("fcntl", _build_fcntl), ("termios", _build_termios), ("tty", _build_tty)):
        existing = sys.modules.get(name)
        if existing is not None and getattr(existing, "__isalchemy_shim__", False):
            continue
        try:
            module = builder()
        except ImportError:  # pragma: no cover
            continue
        module.__isalchemy_shim__ = True  # type: ignore[attr-defined]
        sys.modules[name] = module


install()
