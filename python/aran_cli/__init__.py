"""Python launcher and binary locator for aran-cli (Aran MetaServer client)."""

from __future__ import annotations

from importlib import metadata as _metadata

from ._cli import (
    PLATFORM_BINARIES,
    get_binary_path,
    main,
    resolve_platform_filename,
    run_aran_client,
)

try:
    from ._version import __version__
except ImportError:
    try:
        __version__ = _metadata.version("aran-cli")
    except _metadata.PackageNotFoundError:
        __version__ = "0.0.0"

__all__ = [
    "__version__",
    "PLATFORM_BINARIES",
    "get_binary_path",
    "resolve_platform_filename",
    "run_aran_client",
    "main",
]
