"""Fail-closed Core-side contract for a future Windows Credential Manager adapter.

This module contains no Windows DLL calls. Native operations are injected so the
contract can be tested on any platform; production native bindings are a
separate, reviewed implementation.
"""
from __future__ import annotations

from dataclasses import dataclass
import os
import re
from typing import Protocol


_PROVIDER_ID_RE = re.compile(r"^[a-z][a-z0-9_.-]{0,63}$")
_MAX_SECRET_BYTES = 2048
_TARGET_PREFIX = "PROJECT-JARVIS/Provider/"


class CredentialStoreError(RuntimeError):
    """Stable non-secret failure code; never includes native error text."""

    def __init__(self, code: str):
        self.code = code
        super().__init__(code)


@dataclass(frozen=True, slots=True)
class CredentialStoreIdentity:
    user_sid: str
    logon_session_id: str


class CredentialManagerNativeApi(Protocol):
    """Injected native boundary. A production implementation must use Cred*W."""

    def current_identity(self) -> CredentialStoreIdentity: ...
    def write_generic(self, target: str, secret: bytearray, *, expected_identity: CredentialStoreIdentity) -> None: ...
    def read_generic(self, target: str, *, expected_identity: CredentialStoreIdentity) -> bytearray | None: ...
    def delete_generic(self, target: str, *, expected_identity: CredentialStoreIdentity) -> None: ...


def _target(provider_id: str) -> str:
    if not isinstance(provider_id, str) or not _PROVIDER_ID_RE.fullmatch(provider_id):
        raise CredentialStoreError("CREDENTIAL_PROVIDER_ID_INVALID")
    return _TARGET_PREFIX + provider_id


def _wipe(buffer: bytearray) -> None:
    for index in range(len(buffer)):
        buffer[index] = 0


class WindowsCredentialManagerAdapter:
    """Identity-pinned, bounded wrapper around an injected generic-credential API.

    The default platform guard prevents accidental use outside Windows. Tests
    may explicitly inject platform_name="nt"; that does not make the fake a
    Windows security test and does not load or call native Windows APIs.
    """

    def __init__(
        self,
        native_api: CredentialManagerNativeApi,
        *,
        platform_name: str | None = None,
    ) -> None:
        if not all(callable(getattr(native_api, name, None)) for name in (
            "current_identity", "write_generic", "read_generic", "delete_generic"
        )):
            raise CredentialStoreError("CREDENTIAL_NATIVE_API_INVALID")
        effective_platform = os.name if platform_name is None else platform_name
        if effective_platform != "nt":
            raise CredentialStoreError("CREDENTIAL_PLATFORM_UNSUPPORTED")
        self._native = native_api
        self._identity = self._read_identity()

    def _read_identity(self) -> CredentialStoreIdentity:
        try:
            identity = self._native.current_identity()
        except CredentialStoreError as exc:
            raise CredentialStoreError(exc.code) from None
        except Exception as exc:
            # Preserve only safe exception metadata, never native exception text.
            error_name = type(exc).__name__.upper()
            missing = getattr(exc, "name", None)
            if isinstance(missing, str) and missing.isidentifier():
                error_name += "_" + missing.upper()
            raise CredentialStoreError("CREDENTIAL_IDENTITY_NATIVE_EXCEPTION_" + error_name) from None
        if not isinstance(identity, CredentialStoreIdentity):
            raise CredentialStoreError("CREDENTIAL_IDENTITY_INVALID_TYPE")
        if not isinstance(identity.user_sid, str) or not identity.user_sid:
            raise CredentialStoreError("CREDENTIAL_IDENTITY_SID_EMPTY")
        if not isinstance(identity.logon_session_id, str) or not identity.logon_session_id:
            raise CredentialStoreError("CREDENTIAL_IDENTITY_SESSION_EMPTY")
        return identity

    def _check_identity(self) -> None:
        if self._read_identity() != self._identity:
            raise CredentialStoreError("CREDENTIAL_IDENTITY_CHANGED")

    def write(self, provider_id: str, secret: bytearray) -> None:
        target = _target(provider_id)
        if not isinstance(secret, bytearray) or not 1 <= len(secret) <= _MAX_SECRET_BYTES:
            raise CredentialStoreError("CREDENTIAL_SIZE_INVALID")
        self._check_identity()
        temporary = bytearray(secret)
        try:
            self._native.write_generic(target, temporary, expected_identity=self._identity)
        except Exception:
            raise CredentialStoreError("CREDENTIAL_NATIVE_OPERATION_FAILED") from None
        finally:
            _wipe(temporary)

    def read(self, provider_id: str) -> bytearray:
        target = _target(provider_id)
        self._check_identity()
        try:
            result = self._native.read_generic(target, expected_identity=self._identity)
        except Exception:
            raise CredentialStoreError("CREDENTIAL_NATIVE_OPERATION_FAILED") from None
        if result is None:
            raise CredentialStoreError("CREDENTIAL_NOT_FOUND")
        if not isinstance(result, bytearray) or not 1 <= len(result) <= _MAX_SECRET_BYTES:
            if isinstance(result, bytearray):
                _wipe(result)
            raise CredentialStoreError("CREDENTIAL_SIZE_INVALID")
        return result

    def delete(self, provider_id: str) -> None:
        target = _target(provider_id)
        self._check_identity()
        try:
            self._native.delete_generic(target, expected_identity=self._identity)
        except KeyError:
            raise CredentialStoreError("CREDENTIAL_NOT_FOUND") from None
        except Exception:
            raise CredentialStoreError("CREDENTIAL_NATIVE_OPERATION_FAILED") from None
