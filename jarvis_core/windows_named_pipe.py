"""Restrictive Windows named-pipe transport primitives for the JARVIS Core.

This is a transport foundation only. It deliberately does not dispatch owner
operations or expose enrollment. A trusted launcher must pin the expected
desktop client PID and retain its process handle before this server is enabled.
"""
from __future__ import annotations

import ctypes
import json
import sys
from ctypes import wintypes
from typing import Protocol

from jarvis_core.owner_enrollment import OwnerEnrollmentError

PIPE_NAME = r"\\.\pipe\JARVIS.Core.v1"
_MAX_MESSAGE_BYTES = 64 * 1024
_PIPE_ACCESS_DUPLEX = 0x00000003
_FILE_FLAG_FIRST_PIPE_INSTANCE = 0x00080000
_PIPE_TYPE_MESSAGE = 0x00000004
_PIPE_READMODE_MESSAGE = 0x00000002
_PIPE_WAIT = 0x00000000
_PIPE_REJECT_REMOTE_CLIENTS = 0x00000008
_PIPE_UNLIMITED_INSTANCES = 255
_ERROR_PIPE_CONNECTED = 535
_ERROR_MORE_DATA = 234
_INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value


class _PipeApi(Protocol):
    def create_server(self, name: str) -> int: ...
    def connect(self, handle: int) -> None: ...
    def client_pid(self, handle: int) -> int: ...
    def read_message(self, handle: int, maximum: int) -> bytes: ...
    def write_message(self, handle: int, payload: bytes) -> None: ...
    def disconnect(self, handle: int) -> None: ...
    def close(self, handle: int) -> None: ...


class _SECURITY_ATTRIBUTES(ctypes.Structure):
    _fields_ = [
        ("nLength", wintypes.DWORD),
        ("lpSecurityDescriptor", ctypes.c_void_p),
        ("bInheritHandle", wintypes.BOOL),
    ]


class _TOKEN_USER_SID_AND_ATTRIBUTES(ctypes.Structure):
    _fields_ = [("Sid", ctypes.c_void_p), ("Attributes", wintypes.DWORD)]


class _TOKEN_USER(ctypes.Structure):
    _fields_ = [("User", _TOKEN_USER_SID_AND_ATTRIBUTES)]


class _SID_AND_ATTRIBUTES(ctypes.Structure):
    _fields_ = [("Sid", ctypes.c_void_p), ("Attributes", wintypes.DWORD)]


class _WindowsPipeApi:
    def __init__(self) -> None:
        if sys.platform != "win32":
            raise OwnerEnrollmentError(
                "OWNER_IPC_PLATFORM_UNSUPPORTED",
                "Windows named pipes are unavailable on this platform.",
            )
        self._kernel = ctypes.WinDLL("Kernel32.dll", use_last_error=True)
        self._advapi = ctypes.WinDLL("Advapi32.dll", use_last_error=True)

        self._kernel.GetCurrentProcess.argtypes = []
        self._kernel.GetCurrentProcess.restype = wintypes.HANDLE
        self._kernel.CloseHandle.argtypes = [wintypes.HANDLE]
        self._kernel.CloseHandle.restype = wintypes.BOOL
        self._kernel.LocalFree.argtypes = [ctypes.c_void_p]
        self._kernel.LocalFree.restype = ctypes.c_void_p
        self._kernel.CreateNamedPipeW.argtypes = [
            wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, wintypes.DWORD,
            wintypes.DWORD, wintypes.DWORD, wintypes.DWORD,
            ctypes.POINTER(_SECURITY_ATTRIBUTES)
        ]
        self._kernel.CreateNamedPipeW.restype = wintypes.HANDLE
        self._kernel.ConnectNamedPipe.argtypes = [wintypes.HANDLE, ctypes.c_void_p]
        self._kernel.ConnectNamedPipe.restype = wintypes.BOOL
        self._kernel.GetNamedPipeClientProcessId.argtypes = [
            wintypes.HANDLE, ctypes.POINTER(wintypes.ULONG)
        ]
        self._kernel.GetNamedPipeClientProcessId.restype = wintypes.BOOL
        self._kernel.ReadFile.argtypes = [
            wintypes.HANDLE, ctypes.c_void_p, wintypes.DWORD,
            ctypes.POINTER(wintypes.DWORD), ctypes.c_void_p
        ]
        self._kernel.ReadFile.restype = wintypes.BOOL
        self._kernel.WriteFile.argtypes = [
            wintypes.HANDLE, ctypes.c_void_p, wintypes.DWORD,
            ctypes.POINTER(wintypes.DWORD), ctypes.c_void_p
        ]
        self._kernel.WriteFile.restype = wintypes.BOOL
        self._kernel.DisconnectNamedPipe.argtypes = [wintypes.HANDLE]
        self._kernel.DisconnectNamedPipe.restype = wintypes.BOOL

        self._advapi.OpenProcessToken.argtypes = [
            wintypes.HANDLE, wintypes.DWORD, ctypes.POINTER(wintypes.HANDLE)
        ]
        self._advapi.OpenProcessToken.restype = wintypes.BOOL
        self._advapi.GetTokenInformation.argtypes = [
            wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD,
            ctypes.POINTER(wintypes.DWORD)
        ]
        self._advapi.GetTokenInformation.restype = wintypes.BOOL
        self._advapi.ConvertSidToStringSidW.argtypes = [
            ctypes.c_void_p, ctypes.POINTER(wintypes.LPWSTR)
        ]
        self._advapi.ConvertSidToStringSidW.restype = wintypes.BOOL
        self._advapi.ConvertStringSecurityDescriptorToSecurityDescriptorW.argtypes = [
            wintypes.LPCWSTR, wintypes.DWORD, ctypes.POINTER(ctypes.c_void_p),
            ctypes.POINTER(wintypes.DWORD)
        ]
        self._advapi.ConvertStringSecurityDescriptorToSecurityDescriptorW.restype = wintypes.BOOL

    @staticmethod
    def _fail(operation: str) -> None:
        code = ctypes.get_last_error()
        raise OwnerEnrollmentError(
            f"OWNER_IPC_WIN32_{operation.upper()}",
            f"Windows named-pipe operation failed with error {code}.",
        )

    def _current_logon_sid(self) -> str:
        """Return the unique logon-session SID (SE_GROUP_LOGON_ID)."""
        token = wintypes.HANDLE()
        if not self._advapi.OpenProcessToken(
            self._kernel.GetCurrentProcess(), 0x0008, ctypes.byref(token)
        ):
            self._fail("open_process_token")
        sid_text = wintypes.LPWSTR()
        try:
            needed = wintypes.DWORD()
            self._advapi.GetTokenInformation(
                token, 2, None, 0, ctypes.byref(needed)
            )
            if not needed.value:
                self._fail("token_groups_size")
            buffer = ctypes.create_string_buffer(needed.value)
            if not self._advapi.GetTokenInformation(
                token, 2, buffer, needed.value, ctypes.byref(needed)
            ):
                self._fail("token_groups")
            group_count = ctypes.cast(
                buffer, ctypes.POINTER(wintypes.DWORD)
            ).contents.value
            group_offset = (
                ctypes.sizeof(wintypes.DWORD) + ctypes.sizeof(ctypes.c_void_p) - 1
            ) & ~(ctypes.sizeof(ctypes.c_void_p) - 1)
            stride = ctypes.sizeof(_SID_AND_ATTRIBUTES)
            if group_count > (needed.value - group_offset) // stride:
                raise OwnerEnrollmentError(
                    "OWNER_IPC_TOKEN_GROUPS_MALFORMED",
                    "Windows returned a truncated token-groups buffer.",
                )
            base = ctypes.addressof(buffer) + group_offset
            matches = []
            for index in range(group_count):
                entry = ctypes.cast(
                    base + index * stride,
                    ctypes.POINTER(_SID_AND_ATTRIBUTES),
                ).contents
                if (entry.Attributes & 0xC0000000) == 0xC0000000:
                    matches.append(entry.Sid)
            if len(matches) != 1:
                raise OwnerEnrollmentError(
                    "OWNER_IPC_LOGON_SID_INVALID",
                    "The current token must contain exactly one logon-session SID.",
                )
            if not self._advapi.ConvertSidToStringSidW(
                matches[0], ctypes.byref(sid_text)
            ):
                self._fail("convert_logon_sid")
            return sid_text.value
        finally:
            if sid_text:
                self._kernel.LocalFree(ctypes.cast(sid_text, ctypes.c_void_p))
            self._kernel.CloseHandle(token)

    def create_server(self, name: str) -> int:
        # Restrict access to this logon session, not every session owned by
        # the same account. LocalSystem is retained for service diagnostics.
        # Remote clients are independently rejected by PIPE_REJECT_REMOTE_CLIENTS.
        sid = self._current_logon_sid()
        sddl = f"D:P(A;;GA;;;{sid})(A;;GA;;;SY)"
        descriptor = ctypes.c_void_p()
        if not self._advapi.ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl, 1, ctypes.byref(descriptor), None
        ):
            self._fail("build_pipe_acl")
        try:
            attributes = _SECURITY_ATTRIBUTES(
                ctypes.sizeof(_SECURITY_ATTRIBUTES), descriptor, False
            )
            mode = (
                _PIPE_TYPE_MESSAGE | _PIPE_READMODE_MESSAGE | _PIPE_WAIT
                | _PIPE_REJECT_REMOTE_CLIENTS
            )
            handle = self._kernel.CreateNamedPipeW(
                name,
                _PIPE_ACCESS_DUPLEX | _FILE_FLAG_FIRST_PIPE_INSTANCE,
                mode,
                1,
                _MAX_MESSAGE_BYTES,
                _MAX_MESSAGE_BYTES,
                0,
                ctypes.byref(attributes),
            )
            value = ctypes.cast(handle, ctypes.c_void_p).value
            if value == _INVALID_HANDLE_VALUE or value is None:
                self._fail("create_named_pipe")
            return int(value)
        finally:
            self._kernel.LocalFree(descriptor)

    def connect(self, handle: int) -> None:
        if not self._kernel.ConnectNamedPipe(wintypes.HANDLE(handle), None):
            code = ctypes.get_last_error()
            if code != _ERROR_PIPE_CONNECTED:
                raise OwnerEnrollmentError(
                    "OWNER_IPC_CONNECT_FAILED",
                    f"Named-pipe connection failed with error {code}.",
                )

    def client_pid(self, handle: int) -> int:
        pid = wintypes.ULONG()
        if not self._kernel.GetNamedPipeClientProcessId(
            wintypes.HANDLE(handle), ctypes.byref(pid)
        ):
            self._fail("get_client_pid")
        return int(pid.value)

    def read_message(self, handle: int, maximum: int) -> bytes:
        buffer = ctypes.create_string_buffer(maximum + 1)
        count = wintypes.DWORD()
        ok = self._kernel.ReadFile(
            wintypes.HANDLE(handle), buffer, maximum + 1,
            ctypes.byref(count), None
        )
        if not ok:
            code = ctypes.get_last_error()
            if code == _ERROR_MORE_DATA:
                raise OwnerEnrollmentError(
                    "OWNER_IPC_MESSAGE_TOO_LARGE",
                    "Named-pipe message exceeded the configured limit.",
                )
            raise OwnerEnrollmentError(
                "OWNER_IPC_READ_FAILED",
                f"Named-pipe read failed with error {code}.",
            )
        if count.value > maximum:
            raise OwnerEnrollmentError(
                "OWNER_IPC_MESSAGE_TOO_LARGE",
                "Named-pipe message exceeded the configured limit.",
            )
        return buffer.raw[:count.value]

    def write_message(self, handle: int, payload: bytes) -> None:
        buffer = ctypes.create_string_buffer(payload, len(payload))
        count = wintypes.DWORD()
        if not self._kernel.WriteFile(
            wintypes.HANDLE(handle), buffer, len(payload),
            ctypes.byref(count), None
        ):
            self._fail("write_file")
        if count.value != len(payload):
            raise OwnerEnrollmentError(
                "OWNER_IPC_SHORT_WRITE",
                "Named-pipe message was not written completely.",
            )

    def disconnect(self, handle: int) -> None:
        self._kernel.DisconnectNamedPipe(wintypes.HANDLE(handle))

    def close(self, handle: int) -> None:
        self._kernel.CloseHandle(wintypes.HANDLE(handle))


class WindowsNamedPipeServer:
    """One-client transport pinned to a PID supplied by a trusted launcher.

    The caller must keep the expected process handle alive and independently
    monitor that process. PID pinning alone is not a substitute for that handle.
    """

    def __init__(
        self, *, expected_client_pid: int, api: _PipeApi | None = None,
        name: str = PIPE_NAME,
    ) -> None:
        if not isinstance(expected_client_pid, int) or expected_client_pid <= 0:
            raise OwnerEnrollmentError(
                "OWNER_IPC_EXPECTED_PID_INVALID",
                "A positive trusted-launcher client PID is required.",
            )
        if name != PIPE_NAME:
            raise OwnerEnrollmentError(
                "OWNER_IPC_PIPE_NAME_INVALID",
                "Only the fixed JARVIS Core pipe name is permitted.",
            )
        self._expected_client_pid = expected_client_pid
        self._api = api if api is not None else _WindowsPipeApi()
        self._handle = self._api.create_server(PIPE_NAME)
        self._connected = False

    def accept(self) -> None:
        if self._connected:
            raise OwnerEnrollmentError(
                "OWNER_IPC_ALREADY_CONNECTED", "This pipe instance accepts one client."
            )
        self._api.connect(self._handle)
        actual_pid = self._api.client_pid(self._handle)
        if actual_pid != self._expected_client_pid:
            self._api.disconnect(self._handle)
            raise OwnerEnrollmentError(
                "OWNER_IPC_CLIENT_NOT_TRUSTED",
                "Connected client PID does not match the trusted launcher.",
            )
        self._connected = True

    def read_message(self) -> bytes:
        self._require_connected()
        try:
            return self._api.read_message(self._handle, _MAX_MESSAGE_BYTES)
        except Exception:
            self._disconnect_after_error()
            raise

    def write_message(self, payload: bytes) -> None:
        self._require_connected()
        if not isinstance(payload, bytes) or not payload or len(payload) > _MAX_MESSAGE_BYTES:
            raise OwnerEnrollmentError(
                "OWNER_IPC_MESSAGE_INVALID",
                "Pipe messages must be non-empty bytes no larger than 64 KiB.",
            )
        try:
            self._api.write_message(self._handle, payload)
        except Exception:
            self._disconnect_after_error()
            raise

    def _disconnect_after_error(self) -> None:
        if self._connected:
            try:
                self._api.disconnect(self._handle)
            finally:
                self._connected = False

    def _require_connected(self) -> None:
        if not self._connected:
            raise OwnerEnrollmentError(
                "OWNER_IPC_NOT_CONNECTED", "No trusted desktop client is connected."
            )

    def close(self) -> None:
        if self._handle is not None:
            if self._connected:
                self._api.disconnect(self._handle)
            self._api.close(self._handle)
            self._handle = None
            self._connected = False


def parse_ipc_json_message(payload: bytes) -> dict:
    """Strict JSON decoder; transport callers must still authorize operations."""
    if not isinstance(payload, bytes) or not payload or len(payload) > _MAX_MESSAGE_BYTES:
        raise OwnerEnrollmentError(
            "OWNER_IPC_MESSAGE_INVALID", "Invalid IPC message size or type."
        )
    def unique_object(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("duplicate JSON property")
            result[key] = value
        return result
    try:
        value = json.loads(
            payload.decode("utf-8", errors="strict"),
            object_pairs_hook=unique_object,
            parse_constant=lambda token: (_ for _ in ()).throw(ValueError(token)),
        )
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
        raise OwnerEnrollmentError(
            "OWNER_IPC_JSON_INVALID", "IPC payload must be strict UTF-8 JSON."
        ) from exc
    if not isinstance(value, dict):
        raise OwnerEnrollmentError(
            "OWNER_IPC_ENVELOPE_INVALID", "IPC envelope must be a JSON object."
        )
    return value
