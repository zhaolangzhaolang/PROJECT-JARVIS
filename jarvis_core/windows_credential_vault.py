"""Windows Credential Manager adapter for JARVIS owner private keys.

The adapter uses the current Windows user's Generic Credentials store through
CredWriteW/CredReadW/CredDeleteW. No plaintext-file or environment fallback
exists. The API wrapper is injectable so behavior can be tested off Windows.
"""
from __future__ import annotations

import ctypes
import re
import sys
from ctypes import wintypes
from typing import Protocol

from jarvis_core.key_vault import KeyVaultError

_FINGERPRINT_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
_TARGET_PREFIX = "JARVIS/owner-private-key/"
_CRED_TYPE_GENERIC = 1
_CRED_PERSIST_LOCAL_MACHINE = 2
_ERROR_NOT_FOUND = 1168
_MAX_CREDENTIAL_BLOB = 2560


class _CredentialApi(Protocol):
    def write(self, target: str, blob: bytes, persist: int) -> None: ...
    def read(self, target: str) -> bytes | None: ...
    def delete(self, target: str) -> None: ...


class _CREDENTIALW(ctypes.Structure):
    _fields_ = [
        ("Flags", wintypes.DWORD),
        ("Type", wintypes.DWORD),
        ("TargetName", wintypes.LPWSTR),
        ("Comment", wintypes.LPWSTR),
        ("LastWritten", wintypes.FILETIME),
        ("CredentialBlobSize", wintypes.DWORD),
        ("CredentialBlob", ctypes.POINTER(ctypes.c_ubyte)),
        ("Persist", wintypes.DWORD),
        ("AttributeCount", wintypes.DWORD),
        ("Attributes", ctypes.c_void_p),
        ("TargetAlias", wintypes.LPWSTR),
        ("UserName", wintypes.LPWSTR),
    ]


class _WindowsCredentialApi:
    def __init__(self) -> None:
        if sys.platform != "win32":
            raise KeyVaultError("KEY_VAULT_PLATFORM_UNSUPPORTED")
        self._advapi = ctypes.WinDLL("Advapi32.dll", use_last_error=True)
        self._advapi.CredWriteW.argtypes = [ctypes.POINTER(_CREDENTIALW), wintypes.DWORD]
        self._advapi.CredWriteW.restype = wintypes.BOOL
        self._advapi.CredReadW.argtypes = [
            wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD,
            ctypes.POINTER(ctypes.POINTER(_CREDENTIALW)),
        ]
        self._advapi.CredReadW.restype = wintypes.BOOL
        self._advapi.CredDeleteW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD]
        self._advapi.CredDeleteW.restype = wintypes.BOOL
        self._advapi.CredFree.argtypes = [ctypes.c_void_p]
        self._advapi.CredFree.restype = None

    @staticmethod
    def _raise_api_error(operation: str) -> None:
        code = ctypes.get_last_error()
        raise KeyVaultError(f"KEY_VAULT_API_FAILURE:{operation}:{code}")

    def write(self, target: str, blob: bytes, persist: int) -> None:
        blob_buffer = (ctypes.c_ubyte * len(blob)).from_buffer_copy(blob)
        credential = _CREDENTIALW()
        credential.Flags = 0
        credential.Type = _CRED_TYPE_GENERIC
        credential.TargetName = target
        credential.Comment = "JARVIS owner signing key; current Windows user"
        credential.CredentialBlobSize = len(blob)
        credential.CredentialBlob = ctypes.cast(
            blob_buffer, ctypes.POINTER(ctypes.c_ubyte)
        )
        credential.Persist = persist
        credential.AttributeCount = 0
        credential.Attributes = None
        credential.TargetAlias = None
        credential.UserName = "JARVIS Core"
        if not self._advapi.CredWriteW(ctypes.byref(credential), 0):
            self._raise_api_error("write")

    def read(self, target: str) -> bytes | None:
        pointer = ctypes.POINTER(_CREDENTIALW)()
        if not self._advapi.CredReadW(target, _CRED_TYPE_GENERIC, 0, ctypes.byref(pointer)):
            code = ctypes.get_last_error()
            if code == _ERROR_NOT_FOUND:
                return None
            raise KeyVaultError(f"KEY_VAULT_API_FAILURE:read:{code}")
        try:
            credential = pointer.contents
            size = int(credential.CredentialBlobSize)
            if size < 0 or size > _MAX_CREDENTIAL_BLOB:
                raise KeyVaultError("KEY_VAULT_CREDENTIAL_CORRUPT")
            if size == 0:
                return b""
            return ctypes.string_at(credential.CredentialBlob, size)
        finally:
            self._advapi.CredFree(ctypes.cast(pointer, ctypes.c_void_p))

    def delete(self, target: str) -> None:
        if not self._advapi.CredDeleteW(target, _CRED_TYPE_GENERIC, 0):
            code = ctypes.get_last_error()
            if code != _ERROR_NOT_FOUND:
                raise KeyVaultError(f"KEY_VAULT_API_FAILURE:delete:{code}")


class WindowsCredentialManagerKeyVault:
    """Current-user Windows Credential Manager implementation of KeyVault."""

    def __init__(self, *, api: _CredentialApi | None = None) -> None:
        self._api = api if api is not None else _WindowsCredentialApi()

    @staticmethod
    def _target(owner_fingerprint: str) -> str:
        if not isinstance(owner_fingerprint, str) or not _FINGERPRINT_RE.fullmatch(owner_fingerprint):
            raise KeyVaultError("KEY_VAULT_FINGERPRINT_INVALID")
        return _TARGET_PREFIX + owner_fingerprint

    def store_private_key(self, owner_fingerprint: str, private_key: bytes) -> None:
        target = self._target(owner_fingerprint)
        if not isinstance(private_key, bytes) or len(private_key) != 32:
            raise KeyVaultError("KEY_VAULT_PRIVATE_KEY_INVALID")
        existing = self._api.read(target)
        if existing is not None:
            if existing == private_key:
                return
            raise KeyVaultError("KEY_VAULT_CREDENTIAL_EXISTS")
        self._api.write(target, private_key, _CRED_PERSIST_LOCAL_MACHINE)

    def load_private_key(self, owner_fingerprint: str) -> bytes:
        target = self._target(owner_fingerprint)
        value = self._api.read(target)
        if value is None:
            raise KeyVaultError("KEY_VAULT_CREDENTIAL_NOT_FOUND")
        if len(value) != 32:
            raise KeyVaultError("KEY_VAULT_CREDENTIAL_CORRUPT")
        return bytes(value)

    def delete_private_key(self, owner_fingerprint: str) -> None:
        self._api.delete(self._target(owner_fingerprint))
