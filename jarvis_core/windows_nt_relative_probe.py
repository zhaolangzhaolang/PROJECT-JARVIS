"""Experimental NtCreateFile directory-relative probe; not a trusted backend.

Uses a retained parent directory handle and opens exactly one child component
with OBJ_DONT_REPARSE. This is for Windows CI compatibility experiments only.
"""
from __future__ import annotations

import ctypes
import os
from dataclasses import dataclass

from jarvis_core.windows_native_probe import CreateFile3Handle, WindowsNativeError, probe_createfile3

OBJ_CASE_INSENSITIVE = 0x00000040
OBJ_DONT_REPARSE = 0x00001000
STATUS_SUCCESS = 0x00000000
STATUS_REPARSE_POINT_ENCOUNTERED = 0xC000050B
FILE_LIST_DIRECTORY = 0x00000001
FILE_READ_ATTRIBUTES = 0x00000080
SYNCHRONIZE = 0x00100000
FILE_SHARE_READ = 0x00000001
FILE_OPEN = 0x00000001
FILE_DIRECTORY_FILE = 0x00000001
FILE_SYNCHRONOUS_IO_NONALERT = 0x00000020
FILE_NON_DIRECTORY_FILE = 0x00000040
FILE_READ_DATA = 0x00000001
STATUS_FILE_IS_A_DIRECTORY = 0xC00000BA
MAX_PROBE_READ_BYTES = 1024 * 1024
FILE_SUPPORTS_REPARSE_POINTS = 0x00000080
STATUS_NOT_SUPPORTED = 0xC00000BB
FILE_ATTRIBUTE_DIRECTORY = 0x00000010
FILE_ATTRIBUTE_REPARSE_POINT = 0x00000400
IO_REPARSE_TAG_MOUNT_POINT = 0xA0000003
FILE_INFO_CLASS_STANDARD = 1
FILE_INFO_CLASS_ATTRIBUTE_TAG = 9
FILE_INFO_CLASS_ID = 18
FILE_INFO_CLASS_CASE_SENSITIVE = 23
FILE_CS_FLAG_CASE_SENSITIVE_DIR = 0x00000001


class NtStatusError(OSError):
    def __init__(self, operation: str, status: int):
        self.operation = operation
        self.ntstatus = status & 0xFFFFFFFF
        super().__init__(self.ntstatus, f"{operation} failed with NTSTATUS 0x{self.ntstatus:08X}")


class _UNICODE_STRING(ctypes.Structure):
    _fields_ = [
        ("Length", ctypes.c_ushort),
        ("MaximumLength", ctypes.c_ushort),
        ("Buffer", ctypes.c_void_p),
    ]


class _OBJECT_ATTRIBUTES(ctypes.Structure):
    _fields_ = [
        ("Length", ctypes.c_ulong),
        ("RootDirectory", ctypes.c_void_p),
        ("ObjectName", ctypes.POINTER(_UNICODE_STRING)),
        ("Attributes", ctypes.c_ulong),
        ("SecurityDescriptor", ctypes.c_void_p),
        ("SecurityQualityOfService", ctypes.c_void_p),
    ]


class _IO_STATUS_BLOCK(ctypes.Structure):
    _fields_ = [
        ("Status", ctypes.c_long),
        ("Information", ctypes.c_size_t),
    ]



class _FILE_ATTRIBUTE_TAG_INFO(ctypes.Structure):
    _fields_ = [("FileAttributes", ctypes.c_uint32), ("ReparseTag", ctypes.c_uint32)]


class _FILE_STANDARD_INFO(ctypes.Structure):
    _fields_ = [
        ("AllocationSize", ctypes.c_longlong),
        ("EndOfFile", ctypes.c_longlong),
        ("NumberOfLinks", ctypes.c_uint32),
        ("DeletePending", ctypes.c_ubyte),
        ("Directory", ctypes.c_ubyte),
    ]


class _FILE_CASE_SENSITIVE_INFO(ctypes.Structure):
    _fields_ = [("Flags", ctypes.c_uint32)]


class _FILE_ID_128(ctypes.Structure):
    _fields_ = [("Identifier", ctypes.c_ubyte * 16)]


class _FILE_ID_INFO(ctypes.Structure):
    _fields_ = [("VolumeSerialNumber", ctypes.c_uint64), ("FileId", _FILE_ID_128)]


@dataclass(frozen=True)
class HandleIdentity:
    volume_serial: int
    file_id: bytes
    attributes: int
    reparse_tag: int
    link_count: int
    is_directory: bool
    delete_pending: bool


def inspect_directory_handle(handle: CreateFile3Handle) -> HandleIdentity:
    """Read identity and reparse metadata from the already-open handle."""
    if os.name != "nt":
        raise WindowsNativeError("GetFileInformationByHandleEx is Windows-only", 50)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    query = kernel32.GetFileInformationByHandleEx
    query.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_void_p, ctypes.c_uint32]
    query.restype = ctypes.c_int

    tag_info = _FILE_ATTRIBUTE_TAG_INFO()
    standard_info = _FILE_STANDARD_INFO()
    id_info = _FILE_ID_INFO()
    for info_class, info in (
        (FILE_INFO_CLASS_ATTRIBUTE_TAG, tag_info),
        (FILE_INFO_CLASS_STANDARD, standard_info),
        (FILE_INFO_CLASS_ID, id_info),
    ):
        if not query(handle.value, info_class, ctypes.byref(info), ctypes.sizeof(info)):
            raise WindowsNativeError("GetFileInformationByHandleEx", ctypes.get_last_error())

    validate_no_reparse_tag(int(tag_info.FileAttributes), int(tag_info.ReparseTag))
    if not (tag_info.FileAttributes & FILE_ATTRIBUTE_DIRECTORY) or not standard_info.Directory:
        raise NtStatusError("Handle is not a directory", 0xC0000103)
    # FileCaseSensitiveInfo is queried on the already-open handle. If the
    # filesystem/driver cannot answer, fail closed rather than assume the
    # directory uses Windows' default case-insensitive semantics.
    case_info = _FILE_CASE_SENSITIVE_INFO()
    if not query(handle.value, FILE_INFO_CLASS_CASE_SENSITIVE, ctypes.byref(case_info), ctypes.sizeof(case_info)):
        raise WindowsNativeError("GetFileInformationByHandleEx(FileCaseSensitiveInfo)", ctypes.get_last_error())
    validate_case_sensitive_directory_flags(int(case_info.Flags))
    if standard_info.DeletePending:
        raise NtStatusError("Directory handle is delete-pending", 0xC0000056)

    return HandleIdentity(
        volume_serial=int(id_info.VolumeSerialNumber),
        file_id=bytes(id_info.FileId.Identifier),
        attributes=int(tag_info.FileAttributes),
        reparse_tag=int(tag_info.ReparseTag),
        link_count=int(standard_info.NumberOfLinks),
        is_directory=bool(standard_info.Directory),
        delete_pending=bool(standard_info.DeletePending),
    )



@dataclass(frozen=True)
class VolumeIdentity:
    volume_name: str
    filesystem_name: str
    volume_serial_32: int
    max_component_length: int
    filesystem_flags: int


def validate_supported_volume(info: VolumeIdentity) -> VolumeIdentity:
    """The initial native reader supports only local NTFS volumes."""
    if info.filesystem_name.upper() != "NTFS":
        raise NtStatusError("Unsupported filesystem; only NTFS is enabled", STATUS_NOT_SUPPORTED)
    if not (info.filesystem_flags & FILE_SUPPORTS_REPARSE_POINTS):
        raise NtStatusError("Filesystem does not report reparse-point support", STATUS_NOT_SUPPORTED)
    if info.volume_serial_32 == 0 or info.max_component_length <= 0:
        raise NtStatusError("Volume identity/capability information is incomplete", STATUS_NOT_SUPPORTED)
    return info


def inspect_volume(handle: CreateFile3Handle) -> VolumeIdentity:
    """Query filesystem identity from the retained directory/file handle."""
    if os.name != "nt":
        raise WindowsNativeError("GetVolumeInformationByHandleW is Windows-only", 50)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    query = kernel32.GetVolumeInformationByHandleW
    query.argtypes = [
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.c_uint32,
        ctypes.POINTER(ctypes.c_uint32),
        ctypes.POINTER(ctypes.c_uint32),
        ctypes.POINTER(ctypes.c_uint32),
        ctypes.c_void_p,
        ctypes.c_uint32,
    ]
    query.restype = ctypes.c_int
    volume_name = ctypes.create_unicode_buffer(261)
    filesystem_name = ctypes.create_unicode_buffer(261)
    serial = ctypes.c_uint32()
    max_component = ctypes.c_uint32()
    flags = ctypes.c_uint32()
    if not query(
        handle.value,
        ctypes.cast(volume_name, ctypes.c_void_p),
        len(volume_name),
        ctypes.byref(serial),
        ctypes.byref(max_component),
        ctypes.byref(flags),
        ctypes.cast(filesystem_name, ctypes.c_void_p),
        len(filesystem_name),
    ):
        raise WindowsNativeError("GetVolumeInformationByHandleW", ctypes.get_last_error())
    return validate_supported_volume(
        VolumeIdentity(
            volume_name=volume_name.value,
            filesystem_name=filesystem_name.value,
            volume_serial_32=int(serial.value),
            max_component_length=int(max_component.value),
            filesystem_flags=int(flags.value),
        )
    )


def probe_ntcreatefile_relative() -> bool:
    """Return whether this is Windows with the CreateFile3 prerequisite."""
    return os.name == "nt" and probe_createfile3().redirect_block_flag_eligible


def open_directory_component_no_reparse(
    parent: CreateFile3Handle,
    component: str,
) -> CreateFile3Handle:
    """Open one directory name relative to an already-open parent handle.

    Does not accept a path. Caller must retain parent and verify the returned
    handle's identity and attributes. This probe does not do that verification.
    """
    if not probe_ntcreatefile_relative():
        raise WindowsNativeError("NtCreateFile relative probe unsupported", 127)
    # Enforce parent-directory invariants before every name lookup. This also
    # rejects case-sensitive parents before OBJ_CASE_INSENSITIVE is applied.
    inspect_directory_handle(parent)
    if not isinstance(component, str) or not component or "\x00" in component:
        raise ValueError("A non-empty NUL-free single component is required")
    if component in (".", "..") or any(ch in component for ch in ("\\", "/", ":")):
        raise ValueError("Path separators, dot segments and ADS are forbidden")

    name_buffer = ctypes.create_unicode_buffer(component)
    name_bytes = len(component.encode("utf-16-le"))
    unicode_name = _UNICODE_STRING(
        name_bytes,
        name_bytes + 2,
        ctypes.cast(name_buffer, ctypes.c_void_p),
    )
    attributes = _OBJECT_ATTRIBUTES(
        ctypes.sizeof(_OBJECT_ATTRIBUTES),
        ctypes.c_void_p(parent.value),
        ctypes.pointer(unicode_name),
        OBJ_CASE_INSENSITIVE | OBJ_DONT_REPARSE,
        None,
        None,
    )
    io_status = _IO_STATUS_BLOCK()
    output_handle = ctypes.c_void_p()

    ntdll = ctypes.WinDLL("ntdll", use_last_error=True)
    nt_create_file = ntdll.NtCreateFile
    nt_create_file.argtypes = [
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.c_uint32,
        ctypes.POINTER(_OBJECT_ATTRIBUTES),
        ctypes.POINTER(_IO_STATUS_BLOCK),
        ctypes.c_void_p,
        ctypes.c_uint32,
        ctypes.c_uint32,
        ctypes.c_uint32,
        ctypes.c_uint32,
        ctypes.c_void_p,
        ctypes.c_uint32,
    ]
    nt_create_file.restype = ctypes.c_long

    status = nt_create_file(
        ctypes.byref(output_handle),
        FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES | SYNCHRONIZE,
        ctypes.byref(attributes),
        ctypes.byref(io_status),
        None,
        0,
        FILE_SHARE_READ,
        FILE_OPEN,
        FILE_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT,
        None,
        0,
    )
    if status != STATUS_SUCCESS:
        raise NtStatusError("NtCreateFile", status)
    if not output_handle.value:
        raise NtStatusError("NtCreateFile returned success without a handle", STATUS_SUCCESS)
    return CreateFile3Handle(int(output_handle.value))


def open_file_component_no_reparse(
    parent: CreateFile3Handle,
    component: str,
) -> CreateFile3Handle:
    """Open one regular file relative to an already-open parent directory."""
    if not probe_ntcreatefile_relative():
        raise WindowsNativeError("NtCreateFile relative probe unsupported", 127)
    # Validate the parent handle before the filesystem performs name lookup.
    inspect_directory_handle(parent)
    if not isinstance(component, str) or not component or "\x00" in component:
        raise ValueError("A non-empty NUL-free single component is required")
    if component in (".", "..") or any(ch in component for ch in ("\\", "/", ":")):
        raise ValueError("Path separators, dot segments and ADS are forbidden")

    name_buffer = ctypes.create_unicode_buffer(component)
    name_bytes = len(component.encode("utf-16-le"))
    unicode_name = _UNICODE_STRING(name_bytes, name_bytes + 2, ctypes.cast(name_buffer, ctypes.c_void_p))
    attributes = _OBJECT_ATTRIBUTES(
        ctypes.sizeof(_OBJECT_ATTRIBUTES),
        ctypes.c_void_p(parent.value),
        ctypes.pointer(unicode_name),
        OBJ_CASE_INSENSITIVE | OBJ_DONT_REPARSE,
        None,
        None,
    )
    io_status = _IO_STATUS_BLOCK()
    output_handle = ctypes.c_void_p()
    ntdll = ctypes.WinDLL("ntdll", use_last_error=True)
    nt_create_file = ntdll.NtCreateFile
    nt_create_file.argtypes = [
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.c_uint32,
        ctypes.POINTER(_OBJECT_ATTRIBUTES),
        ctypes.POINTER(_IO_STATUS_BLOCK),
        ctypes.c_void_p,
        ctypes.c_uint32,
        ctypes.c_uint32,
        ctypes.c_uint32,
        ctypes.c_uint32,
        ctypes.c_void_p,
        ctypes.c_uint32,
    ]
    nt_create_file.restype = ctypes.c_long
    status = nt_create_file(
        ctypes.byref(output_handle),
        FILE_READ_DATA | FILE_READ_ATTRIBUTES | SYNCHRONIZE,
        ctypes.byref(attributes),
        ctypes.byref(io_status),
        None,
        0,
        FILE_SHARE_READ,
        FILE_OPEN,
        FILE_NON_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT,
        None,
        0,
    )
    if status != STATUS_SUCCESS:
        raise NtStatusError("NtCreateFile file component", status)
    if not output_handle.value:
        raise NtStatusError("NtCreateFile returned success without a file handle", STATUS_SUCCESS)
    return CreateFile3Handle(int(output_handle.value))


def inspect_file_handle(handle: CreateFile3Handle) -> HandleIdentity:
    """Inspect a file handle and reject directories, reparse points and hard links."""
    if os.name != "nt":
        raise WindowsNativeError("GetFileInformationByHandleEx is Windows-only", 50)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    query = kernel32.GetFileInformationByHandleEx
    query.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_void_p, ctypes.c_uint32]
    query.restype = ctypes.c_int
    tag_info = _FILE_ATTRIBUTE_TAG_INFO()
    standard_info = _FILE_STANDARD_INFO()
    id_info = _FILE_ID_INFO()
    for info_class, info in (
        (FILE_INFO_CLASS_ATTRIBUTE_TAG, tag_info),
        (FILE_INFO_CLASS_STANDARD, standard_info),
        (FILE_INFO_CLASS_ID, id_info),
    ):
        if not query(handle.value, info_class, ctypes.byref(info), ctypes.sizeof(info)):
            raise WindowsNativeError("GetFileInformationByHandleEx", ctypes.get_last_error())
    validate_no_reparse_tag(int(tag_info.FileAttributes), int(tag_info.ReparseTag))
    if tag_info.FileAttributes & FILE_ATTRIBUTE_DIRECTORY or standard_info.Directory:
        raise NtStatusError("Expected a regular file, got a directory", STATUS_FILE_IS_A_DIRECTORY)
    if standard_info.DeletePending:
        raise NtStatusError("File handle is delete-pending", 0xC0000056)
    if standard_info.NumberOfLinks != 1:
        raise NtStatusError("Hard-linked files are not supported", 0xC000000D)
    return HandleIdentity(
        volume_serial=int(id_info.VolumeSerialNumber),
        file_id=bytes(id_info.FileId.Identifier),
        attributes=int(tag_info.FileAttributes),
        reparse_tag=int(tag_info.ReparseTag),
        link_count=int(standard_info.NumberOfLinks),
        is_directory=bool(standard_info.Directory),
        delete_pending=bool(standard_info.DeletePending),
    )


def read_file_handle(handle: CreateFile3Handle, *, max_bytes: int) -> bytes:
    """Read a bounded regular file from its already-open handle only."""
    if not isinstance(max_bytes, int) or isinstance(max_bytes, bool) or not 0 <= max_bytes <= MAX_PROBE_READ_BYTES:
        raise ValueError(f"max_bytes must be between 0 and {MAX_PROBE_READ_BYTES}")
    inspect_file_handle(handle)
    if os.name != "nt":
        raise WindowsNativeError("ReadFile is Windows-only", 50)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    query = kernel32.GetFileInformationByHandleEx
    query.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_void_p, ctypes.c_uint32]
    query.restype = ctypes.c_int
    standard_info = _FILE_STANDARD_INFO()
    if not query(handle.value, FILE_INFO_CLASS_STANDARD, ctypes.byref(standard_info), ctypes.sizeof(standard_info)):
        raise WindowsNativeError("GetFileInformationByHandleEx", ctypes.get_last_error())
    expected_size = int(standard_info.EndOfFile)
    if expected_size < 0 or expected_size > max_bytes:
        raise ValueError("File size exceeds the approved read limit")

    read_file = kernel32.ReadFile
    read_file.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_uint32, ctypes.POINTER(ctypes.c_uint32), ctypes.c_void_p]
    read_file.restype = ctypes.c_int
    chunks: list[bytes] = []
    remaining = expected_size
    while remaining:
        amount = min(remaining, 64 * 1024)
        buffer = ctypes.create_string_buffer(amount)
        received = ctypes.c_uint32()
        if not read_file(handle.value, ctypes.cast(buffer, ctypes.c_void_p), amount, ctypes.byref(received), None):
            raise WindowsNativeError("ReadFile", ctypes.get_last_error())
        if received.value == 0:
            raise WindowsNativeError("ReadFile premature EOF", 38)
        chunks.append(buffer.raw[:received.value])
        remaining -= received.value
    return b"".join(chunks)


def validate_case_sensitive_directory_flags(flags: int) -> None:
    """Reject directories whose name lookup semantics differ from our canonicalizer."""
    if not isinstance(flags, int) or isinstance(flags, bool) or flags < 0:
        raise ValueError("case-sensitivity flags must be a non-negative integer")
    if flags & FILE_CS_FLAG_CASE_SENSITIVE_DIR:
        raise NtStatusError("Case-sensitive directories are not supported", STATUS_NOT_SUPPORTED)
    # Unknown future bits are not silently accepted.
    if flags & ~FILE_CS_FLAG_CASE_SENSITIVE_DIR:
        raise NtStatusError("Unknown case-sensitivity flags", STATUS_NOT_SUPPORTED)


def validate_no_reparse_tag(attributes: int, reparse_tag: int) -> None:
    """Reject every reparse point, including mount points and unknown future tags."""
    if (not isinstance(attributes, int) or isinstance(attributes, bool) or attributes < 0
            or not isinstance(reparse_tag, int) or isinstance(reparse_tag, bool) or reparse_tag < 0):
        raise ValueError("reparse metadata must contain non-negative integers")
    if attributes & FILE_ATTRIBUTE_REPARSE_POINT or reparse_tag != 0:
        category = "volume mount point" if reparse_tag == IO_REPARSE_TAG_MOUNT_POINT else "reparse point"
        raise NtStatusError(f"Handle is a {category}; all reparse tags are unsupported", STATUS_REPARSE_POINT_ENCOUNTERED)
