"""Experimental Windows CreateFile3 primitive; NOT a complete secure backend.

This module deliberately does not implement root-handle-relative opening or
claim that a returned handle is beneath an authorized root. Real file skills
must remain disabled until those missing guarantees are implemented.
"""
from __future__ import annotations

import ctypes
import os
import sys
import ntpath
from dataclasses import dataclass
from typing import Any


FILE_FLAG_DISALLOW_PATH_REDIRECTS = 0x00010000
FILE_FLAG_BACKUP_SEMANTICS = 0x02000000
GENERIC_READ = 0x80000000
FILE_SHARE_READ = 0x00000001
OPEN_EXISTING = 3
INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value
ERROR_PATH_REDIRECTED = 192
ERROR_REPARSE_POINT_ENCOUNTERED = 4395
REDIRECT_REJECTION_ERRORS = frozenset((ERROR_PATH_REDIRECTED, ERROR_REPARSE_POINT_ENCOUNTERED))


@dataclass(frozen=True)
class CreateFile3Probe:
    platform: str
    windows_build: int | None
    export_available: bool
    redirect_block_flag_eligible: bool
    supports_root_relative_open: bool = False
    complete_secure_backend: bool = False


class WindowsNativeError(OSError):
    """Win32 failure with a stable operation label."""

    def __init__(self, operation: str, winerror: int):
        super().__init__(winerror, f"{operation} failed with Win32 error {winerror}")
        self.operation = operation
        self.winerror = winerror


def probe_createfile3() -> CreateFile3Probe:
    if os.name != "nt":
        return CreateFile3Probe(
            platform=sys.platform,
            windows_build=None,
            export_available=False,
            redirect_block_flag_eligible=False,
        )

    build = int(sys.getwindowsversion().build)
    try:
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        available = getattr(kernel32, "CreateFile3", None) is not None
    except (AttributeError, OSError):
        available = False

    # Microsoft documents CreateFile3/FILE_FLAG_DISALLOW_PATH_REDIRECTS
    # for Windows 11 24H2 / Windows Server 2025 and later.
    eligible = bool(available and build >= 26100)
    return CreateFile3Probe(
        platform="windows",
        windows_build=build,
        export_available=available,
        redirect_block_flag_eligible=eligible,
    )


class _CREATEFILE3_EXTENDED_PARAMETERS(ctypes.Structure):
    _fields_ = [
        ("dwSize", ctypes.c_uint32),
        ("dwFileAttributes", ctypes.c_uint32),
        ("dwFileFlags", ctypes.c_uint32),
        ("dwSecurityQosFlags", ctypes.c_uint32),
        ("lpSecurityAttributes", ctypes.c_void_p),
        ("hTemplateFile", ctypes.c_void_p),
    ]


class CreateFile3Handle:
    """Small owning wrapper around a raw Win32 handle."""

    def __init__(self, handle: int):
        self._handle = ctypes.c_void_p(handle)

    @property
    def value(self) -> int:
        if not self._handle or self._handle.value is None:
            raise ValueError("Handle is already closed")
        return int(self._handle.value)

    def close(self) -> None:
        if self._handle and self._handle.value is not None:
            kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
            kernel32.CloseHandle.argtypes = [ctypes.c_void_p]
            kernel32.CloseHandle.restype = ctypes.c_int
            handle = self._handle
            if not kernel32.CloseHandle(handle):
                raise WindowsNativeError("CloseHandle", ctypes.get_last_error())
            self._handle = ctypes.c_void_p()

    def __enter__(self) -> "CreateFile3Handle":
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()


def open_existing_no_redirect(path: str, *, directory: bool = False) -> CreateFile3Handle:
    """Open an existing object read-only with path redirection disabled.

    This is a primitive for Windows CI experiments only. It does NOT anchor
    the open to an authorized root handle and must not be used by JARVIS
    skills or exposed as a complete containment/security guarantee.
    """
    probe = probe_createfile3()
    if not probe.redirect_block_flag_eligible:
        raise WindowsNativeError("CreateFile3 unavailable or unsupported build", 127)
    if not isinstance(path, str) or not path or "\x00" in path:
        raise ValueError("A non-empty NUL-free absolute path is required")
    drive, tail = ntpath.splitdrive(path)
    if not (len(drive) == 2 and drive[1] == ":" and tail[:1] in (chr(92), "/")):
        raise ValueError("Only local drive-letter paths are accepted by this probe")
    if path.startswith(("\\\\\\\\?\\", "\\\\\\\\.\\", "\\\\?\\", "\\\\.\\")):
        raise ValueError("Device namespace paths are not accepted by this probe")
    if ":" in tail or any(part in (".", "..") for part in tail.replace("/", chr(92)).split(chr(92))):
        raise ValueError("ADS and dot-segment paths are not accepted by this probe")

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    create_file3 = getattr(kernel32, "CreateFile3")
    create_file3.argtypes = [
        ctypes.c_wchar_p,
        ctypes.c_uint32,
        ctypes.c_uint32,
        ctypes.c_uint32,
        ctypes.POINTER(_CREATEFILE3_EXTENDED_PARAMETERS),
    ]
    create_file3.restype = ctypes.c_void_p

    flags = FILE_FLAG_DISALLOW_PATH_REDIRECTS
    if directory:
        flags |= FILE_FLAG_BACKUP_SEMANTICS
    params = _CREATEFILE3_EXTENDED_PARAMETERS(
        ctypes.sizeof(_CREATEFILE3_EXTENDED_PARAMETERS),
        0,
        flags,
        0,
        None,
        None,
    )
    ctypes.set_last_error(0)
    handle = create_file3(path, GENERIC_READ, FILE_SHARE_READ, OPEN_EXISTING, ctypes.byref(params))
    if handle == INVALID_HANDLE_VALUE or handle is None:
        error = ctypes.get_last_error()
        raise WindowsNativeError("CreateFile3", error)
    return CreateFile3Handle(int(handle))
