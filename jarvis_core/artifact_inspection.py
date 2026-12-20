"""Read-only inspection of bounded .jskill ZIP packages.

No files are extracted and no package code is imported or executed. This module
accepts package bytes supplied by a trusted Core-owned quarantine receiver.
"""
from __future__ import annotations

import io
import json
from datetime import datetime
import stat
import struct
import unicodedata
import zipfile
from dataclasses import dataclass
from typing import Any, Mapping

from jsonschema import Draft202012Validator

from jarvis_core.provenance import canonical_json, sha256_digest, verify_release_signature
from importlib.resources import files as package_files
from pathlib import Path


PROTOCOL_SCHEMA = json.loads(
    package_files("jarvis_core").joinpath("schemas", "protocol-v0.1.schema.json").read_text(encoding="utf-8")
)
MANIFEST_SCHEMA = {
    "$schema": PROTOCOL_SCHEMA["$schema"],
    "$defs": PROTOCOL_SCHEMA["$defs"],
    "$ref": "#/$defs/SkillManifest",
}


@dataclass(frozen=True)
class ArchiveLimits:
    max_archive_bytes: int = 32 * 1024 * 1024
    max_entries: int = 256
    max_file_bytes: int = 16 * 1024 * 1024
    max_total_bytes: int = 64 * 1024 * 1024
    max_compression_ratio: int = 100
    max_manifest_bytes: int = 256 * 1024
    max_path_depth: int = 8
    max_name_bytes: int = 240


class ArtifactInspectionError(ValueError):
    def __init__(self, code: str, message: str):
        self.code = code
        super().__init__(f"{code}: {message}")


@dataclass(frozen=True)
class ArtifactInspection:
    artifact_digest: str
    manifest_digest: str
    manifest: dict[str, Any]
    entry_count: int
    expanded_bytes: int
    file_count: int


def _fail(code: str, message: str) -> None:
    raise ArtifactInspectionError(code, message)


def _strict_json_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            _fail("MANIFEST_DUPLICATE_KEY", f"Duplicate JSON key: {key!r}")
        result[key] = value
    return result


def _reject_json_constant(value: str) -> None:
    _fail("MANIFEST_NONFINITE_NUMBER", f"Non-standard JSON constant: {value}")


def _validate_entry_name(name: str, *, is_directory: bool, limits: ArchiveLimits) -> tuple[str, str]:
    if not isinstance(name, str) or not name:
        _fail("ARCHIVE_PATH_INVALID", "Empty or invalid archive entry name.")
    if "\x00" in name or "\\" in name or any(ord(ch) < 32 or ord(ch) == 127 for ch in name):
        _fail("ARCHIVE_PATH_INVALID", "NUL, backslash and control characters are forbidden.")
    if name.startswith("/") or name.startswith("//") or ":" in name:
        _fail("ARCHIVE_PATH_ABSOLUTE", "Absolute, UNC, drive and ADS paths are forbidden.")
    if len(name.encode("utf-8")) > limits.max_name_bytes:
        _fail("ARCHIVE_PATH_TOO_LONG", "Archive entry name exceeds byte limit.")
    candidate = name[:-1] if is_directory and name.endswith("/") else name
    if not candidate or candidate.endswith("/"):
        _fail("ARCHIVE_PATH_INVALID", "Empty path component.")
    parts = candidate.split("/")
    if len(parts) > limits.max_path_depth:
        _fail("ARCHIVE_PATH_TOO_DEEP", "Archive path depth exceeds limit.")
    for part in parts:
        if part in ("", ".", "..") or part.endswith((".", " ")):
            _fail("ARCHIVE_PATH_INVALID", "Unsafe path component.")
        stem = part.split(".", 1)[0].upper()
        if stem in {"CON", "PRN", "AUX", "NUL"} or (
            len(stem) == 4 and stem[:3] in {"COM", "LPT"} and stem[3] in "123456789"
        ):
            _fail("ARCHIVE_WINDOWS_RESERVED_NAME", "Windows reserved device name.")
    if candidate not in ("manifest.json", "payload") and not candidate.startswith("payload/"):
        _fail("ARCHIVE_LAYOUT_INVALID", "Only root manifest.json and payload/** are allowed.")
    normalized = unicodedata.normalize("NFC", candidate)
    collision_key = normalized.casefold()
    return candidate, collision_key



def _has_zip64_extra(extra: bytes) -> bool:
    offset = 0
    while offset < len(extra):
        if offset + 4 > len(extra):
            _fail("ARCHIVE_EXTRA_FIELD_INVALID", "Truncated ZIP extra-field header.")
        field_id, field_size = struct.unpack_from("<HH", extra, offset)
        offset += 4
        if offset + field_size > len(extra):
            _fail("ARCHIVE_EXTRA_FIELD_INVALID", "Truncated ZIP extra-field payload.")
        if field_id == 0x0001:
            return True
        offset += field_size
    return False

def _check_local_header(archive: zipfile.ZipFile, info: zipfile.ZipInfo) -> None:
    fp = archive.fp
    if fp is None:
        _fail("ARCHIVE_INVALID", "Archive stream is closed.")
    fp.seek(info.header_offset)
    header = fp.read(30)
    if len(header) != 30:
        _fail("ARCHIVE_LOCAL_HEADER_INVALID", "Truncated local file header.")
    signature, _version, flags, method, _mtime, _mdate, local_crc, local_csize, local_usize, name_len, extra_len = struct.unpack(
        "<IHHHHHIIIHH", header
    )
    if signature != 0x04034B50:
        _fail("ARCHIVE_LOCAL_HEADER_INVALID", "Invalid local file header signature.")
    if flags != info.flag_bits or method != info.compress_type:
        _fail("ARCHIVE_HEADER_MISMATCH", "Local and central flags/compression disagree.")
    if (local_crc, local_csize, local_usize) != (info.CRC, info.compress_size, info.file_size):
        _fail("ARCHIVE_HEADER_MISMATCH", "Local and central CRC/size metadata disagree.")
    local_name = fp.read(name_len)
    local_extra = fp.read(extra_len)
    try:
        central_name = info.orig_filename.encode("utf-8")
    except UnicodeEncodeError:
        _fail("ARCHIVE_FILENAME_ENCODING", "Entry name is not valid UTF-8.")
    if local_name != central_name:
        _fail("ARCHIVE_HEADER_MISMATCH", "Local and central entry names disagree.")
    if _has_zip64_extra(local_extra):
        _fail("ARCHIVE_ZIP64_UNSUPPORTED", "ZIP64 extra fields are not supported.")
    if flags & 0x0008:
        _fail("ARCHIVE_DATA_DESCRIPTOR_UNSUPPORTED", "Data descriptors are not supported.")


def inspect_skill_archive(
    package: bytes,
    *,
    expected_artifact_digest: str,
    expected_manifest_digest: str,
    limits: ArchiveLimits | None = None,
) -> ArtifactInspection:
    """Inspect package bytes in memory; never extracts files or executes package code."""
    limits = limits or ArchiveLimits()
    if not isinstance(package, bytes):
        _fail("ARCHIVE_INPUT_INVALID", "Package must be immutable bytes.")
    if len(package) > limits.max_archive_bytes:
        _fail("ARCHIVE_TOO_LARGE", "Compressed package exceeds configured limit.")
    measured_artifact_digest = sha256_digest(package)
    if measured_artifact_digest != expected_artifact_digest:
        _fail("ARTIFACT_DIGEST_MISMATCH", "Package bytes do not match signed artifact digest.")

    manifest_bytes: bytes | None = None
    expanded_total = 0
    file_count = 0
    seen_names: set[str] = set()
    seen_raw: set[str] = set()
    try:
        archive = zipfile.ZipFile(io.BytesIO(package), mode="r", allowZip64=False)
    except (zipfile.BadZipFile, OSError, ValueError) as exc:
        _fail("ARCHIVE_INVALID", str(exc))

    with archive:
        infos = archive.infolist()
        if not infos or len(infos) > limits.max_entries:
            _fail("ARCHIVE_ENTRY_COUNT", "Archive is empty or entry count exceeds limit.")
        compressed_total = sum(info.compress_size for info in infos if not info.is_dir())
        declared_expanded_total = sum(info.file_size for info in infos if not info.is_dir())
        if declared_expanded_total > limits.max_total_bytes:
            _fail("ARCHIVE_TOTAL_TOO_LARGE", "Declared expanded archive exceeds limit.")
        if declared_expanded_total and (compressed_total == 0 or declared_expanded_total > compressed_total * limits.max_compression_ratio):
            _fail("ARCHIVE_COMPRESSION_RATIO", "Aggregate compression ratio exceeds limit.")
        for info in infos:
            raw_name = info.orig_filename
            is_directory = info.is_dir()
            candidate, collision_key = _validate_entry_name(raw_name, is_directory=is_directory, limits=limits)
            if candidate == "manifest.json" and is_directory:
                _fail("ARCHIVE_LAYOUT_INVALID", "Root manifest.json must be a regular file.")
            if candidate == "payload" and not is_directory:
                _fail("ARCHIVE_LAYOUT_INVALID", "payload root must be a directory.")
            if not is_directory and candidate.casefold().endswith((".zip", ".jskill")):
                _fail("ARCHIVE_NESTED_ARCHIVE", "Nested archive files are not supported.")
            if raw_name in seen_raw or collision_key in seen_names:
                _fail("ARCHIVE_DUPLICATE_PATH", "Duplicate or normalized-colliding archive path.")
            seen_raw.add(raw_name)
            seen_names.add(collision_key)

            if info.flag_bits & 0x0001:
                _fail("ARCHIVE_ENCRYPTED", "Encrypted entries are not supported.")
            if info.flag_bits & 0x0008:
                _fail("ARCHIVE_DATA_DESCRIPTOR_UNSUPPORTED", "Data descriptors are not supported.")
            if info.compress_type not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED):
                _fail("ARCHIVE_COMPRESSION_UNSUPPORTED", "Only stored and deflate compression are supported.")
            if info.file_size < 0 or info.compress_size < 0 or info.file_size > limits.max_file_bytes:
                _fail("ARCHIVE_FILE_TOO_LARGE", "Entry size is invalid or exceeds limit.")
            if info.file_size and info.compress_size == 0:
                _fail("ARCHIVE_COMPRESSION_RATIO", "Non-empty entry has zero compressed size.")
            if info.compress_size and info.file_size > info.compress_size * limits.max_compression_ratio:
                _fail("ARCHIVE_COMPRESSION_RATIO", "Entry compression ratio exceeds limit.")
            if info.file_size > 0xFFFFFFFF or info.compress_size > 0xFFFFFFFF:
                _fail("ARCHIVE_ZIP64_UNSUPPORTED", "ZIP64-sized entries are not supported.")
            if info.extract_version >= 45 or info.volume != 0:
                _fail("ARCHIVE_ZIP64_UNSUPPORTED", "ZIP64 or multi-disk entries are not supported.")
            if _has_zip64_extra(info.extra):
                _fail("ARCHIVE_ZIP64_UNSUPPORTED", "ZIP64 extra fields are not supported.")

            mode = (info.external_attr >> 16) & 0xFFFF
            file_type = stat.S_IFMT(mode)
            if file_type not in (0, stat.S_IFREG, stat.S_IFDIR):
                _fail("ARCHIVE_SPECIAL_FILE", "Symlinks and special file types are forbidden.")
            if is_directory and file_type not in (0, stat.S_IFDIR):
                _fail("ARCHIVE_SPECIAL_FILE", "Directory metadata conflicts with file type.")
            if not is_directory and file_type == stat.S_IFDIR:
                _fail("ARCHIVE_SPECIAL_FILE", "File metadata conflicts with directory type.")

            _check_local_header(archive, info)
            if is_directory:
                if info.file_size != 0:
                    _fail("ARCHIVE_DIRECTORY_NOT_EMPTY", "Directory entries must have zero expanded content.")
                try:
                    with archive.open(info, "r") as directory_stream:
                        if directory_stream.read(1):
                            _fail("ARCHIVE_DIRECTORY_NOT_EMPTY", "Directory entry contains expanded content.")
                except (zipfile.BadZipFile, RuntimeError, EOFError, OSError) as exc:
                    _fail("ARCHIVE_ENTRY_CORRUPT", str(exc))
                continue

            file_count += 1
            if candidate == "manifest.json" and info.file_size > limits.max_manifest_bytes:
                _fail("MANIFEST_TOO_LARGE", "Manifest exceeds configured limit.")

            actual_entry_bytes = 0
            collected = bytearray() if candidate == "manifest.json" else None
            prefix = bytearray()
            try:
                with archive.open(info, "r") as source:
                    while True:
                        chunk = source.read(64 * 1024)
                        if not chunk:
                            break
                        actual_entry_bytes += len(chunk)
                        expanded_total += len(chunk)
                        if len(prefix) < 4:
                            prefix.extend(chunk[:4-len(prefix)])
                        if actual_entry_bytes > limits.max_file_bytes:
                            _fail("ARCHIVE_FILE_TOO_LARGE", "Actual expanded file exceeds limit.")
                        if expanded_total > limits.max_total_bytes:
                            _fail("ARCHIVE_TOTAL_TOO_LARGE", "Actual expanded archive exceeds limit.")
                        if collected is not None:
                            if len(collected) + len(chunk) > limits.max_manifest_bytes:
                                _fail("MANIFEST_TOO_LARGE", "Manifest exceeds configured limit.")
                            collected.extend(chunk)
            except (zipfile.BadZipFile, RuntimeError, EOFError, OSError) as exc:
                _fail("ARCHIVE_ENTRY_CORRUPT", str(exc))
            if actual_entry_bytes != info.file_size:
                _fail("ARCHIVE_SIZE_MISMATCH", "Expanded entry size differs from central directory.")
            if bytes(prefix) in (b"PK\\x03\\x04", b"PK\\x05\\x06", b"PK\\x07\\x08"):
                _fail("ARCHIVE_NESTED_ARCHIVE", "Nested ZIP content is not supported.")
            if collected is not None:
                manifest_bytes = bytes(collected)

    if manifest_bytes is None:
        _fail("MANIFEST_MISSING", "Root manifest.json is required.")
    try:
        manifest_text = manifest_bytes.decode("utf-8", errors="strict")
        manifest = json.loads(
            manifest_text,
            object_pairs_hook=_strict_json_object,
            parse_constant=_reject_json_constant,
        )
    except ArtifactInspectionError:
        raise
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError) as exc:
        _fail("MANIFEST_JSON_INVALID", str(exc))
    if not isinstance(manifest, dict):
        _fail("MANIFEST_SCHEMA_INVALID", "Manifest root must be a JSON object.")
    validator = Draft202012Validator(MANIFEST_SCHEMA)
    errors = sorted(validator.iter_errors(manifest), key=lambda error: list(error.path))
    if errors:
        _fail("MANIFEST_SCHEMA_INVALID", errors[0].message)
    measured_manifest_digest = sha256_digest(canonical_json(manifest).encode("utf-8"))
    if measured_manifest_digest != expected_manifest_digest:
        _fail("MANIFEST_DIGEST_MISMATCH", "Canonical Manifest digest does not match signed statement.")

    return ArtifactInspection(
        artifact_digest=measured_artifact_digest,
        manifest_digest=measured_manifest_digest,
        manifest=manifest,
        entry_count=len(infos),
        expanded_bytes=expanded_total,
        file_count=file_count,
    )


def verify_and_inspect_skill_archive(
    package: bytes,
    *,
    trust_root: Mapping[str, Any],
    signed_statement: Mapping[str, Any],
    signature_b64: str,
    limits: ArchiveLimits | None = None,
    now: datetime,
) -> ArtifactInspection:
    """Verify publisher signature, inspect exact package bytes, and bind Manifest identity.

    The caller must obtain trust_root from the Core-owned trust store. This
    function does not persist provenance, review policy, or enable the skill.
    """
    if not isinstance(now, datetime) or now.tzinfo is None or now.utcoffset() is None:
        raise ArtifactInspectionError("ARTIFACT_TRUSTED_TIME_REQUIRED", "Publisher verification requires a timezone-aware Core timestamp.")
    verify_release_signature(trust_root, signed_statement, signature_b64, now=now)
    result = inspect_skill_archive(
        package,
        expected_artifact_digest=signed_statement["artifact_digest"],
        expected_manifest_digest=signed_statement["manifest_digest"],
        limits=limits,
    )
    manifest = result.manifest
    if manifest["skill_id"] != signed_statement["skill_id"]:
        _fail("PROVENANCE_SKILL_ID_MISMATCH", "Manifest skill_id differs from signed release statement.")
    if manifest["skill_version"] != signed_statement["skill_version"]:
        _fail("PROVENANCE_SKILL_VERSION_MISMATCH", "Manifest skill_version differs from signed release statement.")
    if manifest["publisher"]["identity"] != signed_statement["publisher_id"]:
        _fail("PROVENANCE_PUBLISHER_MISMATCH", "Manifest publisher identity differs from signed release statement.")
    return result
