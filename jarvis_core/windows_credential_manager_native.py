"Windows Credential Manager native boundary (current-logon-session only)."
from __future__ import annotations
import ctypes
import os
from ctypes import wintypes
from .windows_credential_manager import CredentialStoreError, CredentialStoreIdentity

_ERROR_NOT_FOUND = 1168
_TOKEN_QUERY = 0x0008
_TOKEN_USER = 1
_TOKEN_STATISTICS_CLASS = 10
_CRED_TYPE_GENERIC = 1
_CRED_PERSIST_SESSION = 1

class _LUID(ctypes.Structure):
    _fields_ = [("LowPart", wintypes.DWORD), ("HighPart", wintypes.LONG)]

class _TOKEN_STATISTICS_STRUCT(ctypes.Structure):
    _fields_ = [("TokenId", _LUID), ("AuthenticationId", _LUID),
        ("ExpirationTime", ctypes.c_longlong), ("TokenType", wintypes.DWORD),
        ("ImpersonationLevel", wintypes.DWORD), ("DynamicCharged", wintypes.DWORD),
        ("DynamicAvailable", wintypes.DWORD), ("GroupCount", wintypes.DWORD),
        ("PrivilegeCount", wintypes.DWORD), ("ModifiedId", _LUID)]

class _CREDENTIALW(ctypes.Structure):
    _fields_ = [("Flags", wintypes.DWORD), ("Type", wintypes.DWORD),
        ("TargetName", wintypes.LPWSTR), ("Comment", wintypes.LPWSTR),
        ("LastWritten", ctypes.c_longlong), ("CredentialBlobSize", wintypes.DWORD),
        ("CredentialBlob", ctypes.c_void_p), ("Persist", wintypes.DWORD),
        ("AttributeCount", wintypes.DWORD), ("Attributes", ctypes.c_void_p),
        ("TargetAlias", wintypes.LPWSTR), ("UserName", wintypes.LPWSTR)]

class WindowsCredentialManagerNativeApi:
    """Concrete Cred*W implementation; only valid on Windows."""
    def __init__(self) -> None:
        if os.name != "nt":
            raise CredentialStoreError("CREDENTIAL_PLATFORM_UNSUPPORTED")
        try:
            self._kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
            self._advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
            self._configure_functions()
        except Exception as exc:
            # Include only a validated missing attribute identifier, never exception text.
            missing = getattr(exc, "name", None)
            if isinstance(missing, str) and missing.isidentifier():
                detail = "_" + missing.upper()
            else:
                detail = "_" + type(exc).__name__.upper()
            raise CredentialStoreError("CREDENTIAL_NATIVE_API_UNAVAILABLE" + detail) from None

    def _configure_functions(self) -> None:
        k, a = self._kernel32, self._advapi32
        k.GetCurrentProcess.restype = wintypes.HANDLE
        a.OpenProcessToken.argtypes = [wintypes.HANDLE, wintypes.DWORD, ctypes.POINTER(wintypes.HANDLE)]
        a.OpenProcessToken.restype = wintypes.BOOL
        a.GetTokenInformation.argtypes = [wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD)]
        a.GetTokenInformation.restype = wintypes.BOOL
        k.CloseHandle.argtypes = [wintypes.HANDLE]
        k.CloseHandle.restype = wintypes.BOOL
        a.ConvertSidToStringSidW.argtypes = [ctypes.c_void_p, ctypes.POINTER(wintypes.LPWSTR)]
        a.ConvertSidToStringSidW.restype = wintypes.BOOL
        k.LocalFree.argtypes = [ctypes.c_void_p]
        k.LocalFree.restype = ctypes.c_void_p
        a.CredWriteW.argtypes = [ctypes.POINTER(_CREDENTIALW), wintypes.DWORD]
        a.CredWriteW.restype = wintypes.BOOL
        a.CredReadW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, ctypes.POINTER(ctypes.POINTER(_CREDENTIALW))]
        a.CredReadW.restype = wintypes.BOOL
        a.CredDeleteW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD]
        a.CredDeleteW.restype = wintypes.BOOL
        a.CredFree.argtypes = [ctypes.c_void_p]
        a.CredFree.restype = None

    def current_identity(self) -> CredentialStoreIdentity:
        token = wintypes.HANDLE()
        try:
            if not self._advapi32.OpenProcessToken(self._kernel32.GetCurrentProcess(), _TOKEN_QUERY, ctypes.byref(token)):
                raise CredentialStoreError("CREDENTIAL_IDENTITY_OPEN_TOKEN_FAILED")
        except ctypes.ArgumentError:
            raise CredentialStoreError("CREDENTIAL_IDENTITY_OPEN_TOKEN_ARGUMENT_ERROR") from None
        sid_text = wintypes.LPWSTR()
        stage = "TOKEN_USER_SIZE"
        try:
            size = wintypes.DWORD()
            self._advapi32.GetTokenInformation(token, _TOKEN_USER, None, 0, ctypes.byref(size))
            if not size.value:
                raise CredentialStoreError("CREDENTIAL_IDENTITY_TOKEN_USER_SIZE_FAILED")
            user_buffer = ctypes.create_string_buffer(size.value)
            stage = "TOKEN_USER_READ"
            if not self._advapi32.GetTokenInformation(token, _TOKEN_USER, ctypes.cast(user_buffer, ctypes.c_void_p), size.value, ctypes.byref(size)):
                raise CredentialStoreError("CREDENTIAL_IDENTITY_TOKEN_USER_READ_FAILED")
            sid_pointer = ctypes.cast(user_buffer, ctypes.POINTER(ctypes.c_void_p))[0]
            stage = "SID_CONVERSION"
            if not self._advapi32.ConvertSidToStringSidW(sid_pointer, ctypes.byref(sid_text)):
                raise CredentialStoreError("CREDENTIAL_IDENTITY_SID_CONVERSION_FAILED")
            stats = _TOKEN_STATISTICS_STRUCT()
            stats_size = wintypes.DWORD()
            stage = "TOKEN_STATISTICS"
            if not self._advapi32.GetTokenInformation(token, _TOKEN_STATISTICS_CLASS, ctypes.cast(ctypes.byref(stats), ctypes.c_void_p), ctypes.sizeof(stats), ctypes.byref(stats_size)):
                raise CredentialStoreError("CREDENTIAL_IDENTITY_TOKEN_STATISTICS_FAILED")
            luid = stats.AuthenticationId
            session = f"{luid.HighPart & 0xffffffff:08x}{luid.LowPart:08x}"
            return CredentialStoreIdentity(sid_text.value, session)
        except ctypes.ArgumentError:
            raise CredentialStoreError("CREDENTIAL_IDENTITY_" + stage + "_ARGUMENT_ERROR") from None
        finally:
            if sid_text:
                self._kernel32.LocalFree(ctypes.cast(sid_text, ctypes.c_void_p))
            self._kernel32.CloseHandle(token)

    def _assert_identity(self, expected_identity: CredentialStoreIdentity) -> None:
        if self.current_identity() != expected_identity:
            raise CredentialStoreError("CREDENTIAL_IDENTITY_CHANGED")

    def write_generic(self, target: str, secret: bytearray, *, expected_identity: CredentialStoreIdentity) -> None:
        self._assert_identity(expected_identity)
        blob = (ctypes.c_ubyte * len(secret)).from_buffer(secret)
        record = _CREDENTIALW()
        record.Type = _CRED_TYPE_GENERIC
        record.TargetName = target
        record.CredentialBlobSize = len(secret)
        record.CredentialBlob = ctypes.cast(blob, ctypes.c_void_p)
        record.Persist = _CRED_PERSIST_SESSION
        record.UserName = "PROJECT-JARVIS"
        if not self._advapi32.CredWriteW(ctypes.byref(record), 0):
            raise OSError("credential write failed")

    def read_generic(self, target: str, *, expected_identity: CredentialStoreIdentity) -> bytearray | None:
        self._assert_identity(expected_identity)
        pointer = ctypes.POINTER(_CREDENTIALW)()
        if not self._advapi32.CredReadW(target, _CRED_TYPE_GENERIC, 0, ctypes.byref(pointer)):
            if ctypes.get_last_error() == _ERROR_NOT_FOUND:
                return None
            raise OSError("credential read failed")
        try:
            record = pointer.contents
            length = int(record.CredentialBlobSize)
            if length == 0 or not record.CredentialBlob:
                return bytearray()
            if length > 2560:
                return bytearray(b"x" * 2561)
            return bytearray(ctypes.string_at(record.CredentialBlob, length))
        finally:
            self._advapi32.CredFree(pointer)

    def delete_generic(self, target: str, *, expected_identity: CredentialStoreIdentity) -> None:
        self._assert_identity(expected_identity)
        if not self._advapi32.CredDeleteW(target, _CRED_TYPE_GENERIC, 0):
            if ctypes.get_last_error() == _ERROR_NOT_FOUND:
                raise KeyError(target)
            raise OSError("credential delete failed")
