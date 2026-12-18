"""Locate and execute the bundled native aran-client Go binary."""

from __future__ import annotations

import os
import platform
import signal
import stat
import subprocess
import sys
import threading
from pathlib import Path
from typing import Mapping, NoReturn, Sequence

PLATFORM_BINARIES: dict[tuple[str, str], str] = {
    ("windows", "amd64"): "aran-client-windows-amd64.exe",
    ("windows", "arm64"): "aran-client-windows-arm64.exe",
    ("darwin", "amd64"): "aran-client-darwin-amd64",
    ("darwin", "arm64"): "aran-client-darwin-arm64",
    ("linux", "amd64"): "aran-client-linux-amd64",
    ("linux", "arm64"): "aran-client-linux-arm64",
}

_FALLBACK_KEYS: dict[tuple[str, str], tuple[tuple[str, str], ...]] = {
    ("darwin", "arm64"): (("darwin", "amd64"),),
    ("windows", "arm64"): (("windows", "amd64"),),
}


def _normalize_os(system: str | None = None) -> str:
    raw = (system or platform.system()).strip().lower()
    if raw.startswith("win") or raw in {"msys", "cygwin"}:
        return "windows"
    if raw == "darwin":
        return "darwin"
    if raw == "linux":
        return "linux"
    return raw


def _normalize_arch(machine: str | None = None) -> str:
    raw = (machine or platform.machine()).strip().lower()
    if raw in {"x86_64", "amd64", "x64"}:
        return "amd64"
    if raw in {"aarch64", "arm64", "armv8b", "armv8l"}:
        return "arm64"
    return raw


def resolve_platform_filename(
    system: str | None = None,
    machine: str | None = None,
) -> str | None:
    """Return the expected native binary filename for the given OS/arch."""
    return PLATFORM_BINARIES.get((_normalize_os(system), _normalize_arch(machine)))


def _ensure_executable(bin_path: Path) -> None:
    if os.name == "nt":
        return
    if not os.access(bin_path, os.X_OK):
        try:
            current = bin_path.stat().st_mode
            bin_path.chmod(current | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
        except OSError:
            # Ignore if installed in a read-only directory; exec will surface any real error.
            pass


def get_binary_path(
    system: str | None = None,
    machine: str | None = None,
) -> Path:
    """Resolve the path to the native aran-client executable."""
    override = os.environ.get("ARAN_CLIENT_BINARY", "").strip()
    if override:
        override_path = Path(override)
        if not override_path.is_file():
            raise FileNotFoundError(
                f"ARAN_CLIENT_BINARY points to a missing file: {override}"
            )
        _ensure_executable(override_path)
        return override_path

    os_name = _normalize_os(system)
    arch_name = _normalize_arch(machine)
    key = (os_name, arch_name)
    primary = PLATFORM_BINARIES.get(key)
    if primary is None:
        supported = ", ".join(f"{k[0]}-{k[1]}" for k in PLATFORM_BINARIES)
        raise RuntimeError(
            f'Unsupported platform "{os_name}-{arch_name}" for aran-cli. '
            f"Supported targets: {supported}. "
            "You can build aran-client from source with Go and set "
            "ARAN_CLIENT_BINARY=/path/to/aran-client."
        )

    bin_dir = Path(__file__).resolve().parent / "_bin"
    candidates = [primary]
    for fb_key in _FALLBACK_KEYS.get(key, ()):
        fb_name = PLATFORM_BINARIES.get(fb_key)
        if fb_name:
            candidates.append(fb_name)

    for name in candidates:
        candidate = bin_dir / name
        if candidate.is_file():
            _ensure_executable(candidate)
            return candidate

    raise FileNotFoundError(
        f'Missing bundled binary "{primary}" in {bin_dir} for {os_name}-{arch_name}. '
        "Reinstall the platform wheel for aran-cli, or set "
        "ARAN_CLIENT_BINARY=/path/to/aran-client."
    )


def run_aran_client(
    args: Sequence[str] | None = None,
    *,
    cwd: str | os.PathLike[str] | None = None,
    env: Mapping[str, str] | None = None,
) -> int:
    """Run the bundled aran-client binary in a subprocess and return its exit code."""
    bin_path = get_binary_path()
    argv = [str(bin_path), *(sys.argv[1:] if args is None else args)]
    proc_env = dict(os.environ) if env is None else dict(env)

    is_main_thread = threading.current_thread() is threading.main_thread()
    saved_handlers: dict[int, object] = {}

    if os.name == "nt" and is_main_thread:
        # Windows delivers CTRL_C_EVENT directly to the console group; let the Go binary
        # handle graceful unmount & shutdown without Python interrupting early.
        saved_handlers[signal.SIGINT] = signal.getsignal(signal.SIGINT)
        signal.signal(signal.SIGINT, signal.SIG_IGN)

    proc: subprocess.Popen[bytes] | None = None
    try:
        proc = subprocess.Popen(argv, cwd=cwd, env=proc_env)
        if os.name != "nt" and is_main_thread:
            for sig_name in ("SIGTERM", "SIGHUP"):
                sig = getattr(signal, sig_name, None)
                if sig is None:
                    continue
                saved_handlers[sig] = signal.getsignal(sig)

                def _forward(signum: int, _frame: object, p: subprocess.Popen[bytes] = proc) -> None:
                    try:
                        p.send_signal(signum)
                    except OSError:
                        pass

                signal.signal(sig, _forward)

        while True:
            try:
                code = proc.wait()
                break
            except KeyboardInterrupt:
                is_tty = False
                if sys.stdin is not None and not sys.stdin.closed:
                    try:
                        is_tty = bool(sys.stdin.isatty())
                    except (AttributeError, ValueError, OSError):
                        is_tty = False
                if os.name != "nt" and not is_tty:
                    # Only forward SIGINT when not attached to a foreground TTY;
                    # on a foreground TTY the kernel already sent SIGINT to the process group.
                    try:
                        proc.send_signal(signal.SIGINT)
                    except OSError:
                        pass
        return 128 + (-code) if code < 0 else code
    finally:
        for sig, prev in saved_handlers.items():
            try:
                signal.signal(sig, prev)  # type: ignore[arg-type]
            except (OSError, ValueError):
                pass


def main(argv: Sequence[str] | None = None) -> NoReturn:
    """Console script entry point for `aran-cli` and `aran-client`."""
    try:
        bin_path = get_binary_path()
    except Exception as exc:  # noqa: BLE001
        print(f"aran-cli: {exc}", file=sys.stderr)
        raise SystemExit(1) from exc

    cli_args = list(sys.argv[1:] if argv is None else argv)

    if os.name != "nt":
        try:
            os.execv(str(bin_path), [str(bin_path), *cli_args])
        except OSError as exc:
            print(f"aran-cli: failed to execute {bin_path}: {exc}", file=sys.stderr)
            raise SystemExit(126 if isinstance(exc, PermissionError) else 127) from exc

    raise SystemExit(run_aran_client(cli_args))
