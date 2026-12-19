"""Typed resource canonicalization and fail-closed permission containment.

This module performs lexical identity checks only. It does not resolve symlinks,
Windows reparse points, mount points, DNS, redirects, or filesystem existence.
A real executor MUST repeat physical-path checks immediately before opening a
resource, using handle-based/no-follow semantics where the platform supports it.
"""
from __future__ import annotations

import ntpath
import posixpath
import re
from urllib.parse import parse_qsl, quote, urlencode, urlsplit, urlunsplit

from jarvis_core.validation import CoreValidationError


_DRIVE = re.compile(r"^[A-Za-z]:[\\/]")
_WORKSPACE = re.compile(r"^workspace:(/.*)$", re.IGNORECASE)
_SCHEME = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*:")


def _fail(message: str) -> CoreValidationError:
    return CoreValidationError("RESOURCE_IDENTITY_INVALID", message)


def _safe_segments(path: str) -> list[str]:
    if "\x00" in path:
        raise _fail("NUL is not allowed in resource paths.")
    segments = []
    for part in path.replace("\\", "/").split("/"):
        if part in {"", "."}:
            continue
        if part == "..":
            raise _fail("Parent traversal segments are not allowed.")
        if part.endswith((".", " ")):
            raise _fail("Windows ambiguous trailing dots or spaces are not allowed.")
        if re.match(r"^(CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(?:\\.|$)", part, re.I):
            raise _fail("Windows reserved device names are not allowed.")
        segments.append(part)
    return segments


def canonicalize_filesystem_ref(value: str) -> str:
    """Canonicalize absolute POSIX, drive, UNC, or workspace URI paths."""
    if not isinstance(value, str) or not value or "\x00" in value:
        raise _fail("Filesystem resource must be a non-empty string.")
    workspace = _WORKSPACE.match(value)
    if workspace:
        parts = _safe_segments(workspace.group(1))
        return "workspace:/" + "/".join(p.casefold() for p in parts)

    if value.startswith("\\\\") or value.startswith("//"):
        raw = value.replace("/", "\\")
        pieces = [p for p in raw.split("\\") if p]
        if len(pieces) < 2:
            raise _fail("UNC paths must include a server and share.")
        server, share, *rest = pieces
        if any(":" in p for p in pieces):
            raise _fail("Alternate data streams are not allowed.")
        tail = _safe_segments("/".join(rest))
        return "\\\\" + server.casefold() + "\\" + share.casefold() + (
            "\\" + "\\".join(p.casefold() for p in tail) if tail else ""
        )

    if _DRIVE.match(value):
        drive = value[:2].casefold()
        raw_tail = value[2:].replace("/", "\\")
        if ":" in raw_tail:
            raise _fail("Alternate data streams are not allowed.")
        tail = _safe_segments(raw_tail)
        return drive + "\\" + "\\".join(p.casefold() for p in tail)

    if value.startswith("/"):
        tail = _safe_segments(value)
        return "/" + "/".join(tail)

    raise _fail("Filesystem paths must be absolute or use workspace:/ identity.")


def canonicalize_url(value: str) -> str:
    """Canonicalize HTTP(S) origins and paths; reject credentials and fragments."""
    if not isinstance(value, str) or not value:
        raise _fail("URL resource must be a non-empty string.")
    try:
        parsed = urlsplit(value)
        if parsed.scheme.lower() not in {"http", "https"} or not parsed.hostname:
            raise _fail("Only absolute HTTP(S) URLs are supported.")
        if parsed.username is not None or parsed.password is not None:
            raise _fail("URLs containing credentials are not allowed.")
        if parsed.fragment:
            raise _fail("URL fragments are not resource identity.")
        port = parsed.port
        host = parsed.hostname.encode("idna").decode("ascii").lower()
        if ":" in host and not host.startswith("["):
            host = "[" + host + "]"
        if port and not ((parsed.scheme.lower() == "http" and port == 80)
                         or (parsed.scheme.lower() == "https" and port == 443)):
            host += f":{port}"
        path = quote(posixpath.normpath(parsed.path or "/"), safe="/%:@!$&'()*+,;=-._~")
        if not path.startswith("/"):
            path = "/" + path
        query = urlencode(sorted(parse_qsl(parsed.query, keep_blank_values=True)), doseq=True)
        return urlunsplit((parsed.scheme.lower(), host, path, query, ""))
    except (ValueError, UnicodeError) as exc:
        if isinstance(exc, CoreValidationError):
            raise
        raise _fail("Malformed URL resource.") from exc


def canonicalize_resource_ref(permission_type: str, value: str) -> str:
    if permission_type.startswith("filesystem."):
        return canonicalize_filesystem_ref(value)
    if permission_type in {"network.http", "network.https"}:
        result = canonicalize_url(value)
        if permission_type == "network.http" and not result.startswith("http://"):
            raise _fail("HTTP permission cannot authorize HTTPS identity.")
        if permission_type == "network.https" and not result.startswith("https://"):
            raise _fail("HTTPS permission cannot authorize HTTP identity.")
        return result
    if not isinstance(value, str) or not value or "\x00" in value:
        raise _fail("Resource identity must be a non-empty string.")
    return value


def resource_is_within_scope(permission_type: str, target: str, scope: str) -> bool:
    """Check canonical containment; unknown resource types require exact identity."""
    target_id = canonicalize_resource_ref(permission_type, target)
    scope_id = canonicalize_resource_ref(permission_type, scope)
    if permission_type.startswith("filesystem."):
        if target_id.startswith("workspace:/") or scope_id.startswith("workspace:/"):
            if not (target_id.startswith("workspace:/") and scope_id.startswith("workspace:/")):
                return False
            root = scope_id.rstrip("/") or "workspace:/"
            return target_id == root or target_id.startswith(root.rstrip("/") + "/")
        if target_id.startswith("\\\\") or scope_id.startswith("\\\\"):
            if not (target_id.startswith("\\\\") and scope_id.startswith("\\\\")):
                return False
            return ntpath.commonpath([target_id, scope_id]) == scope_id
        if re.match(r"^[a-z]:\\", target_id) or re.match(r"^[a-z]:\\", scope_id):
            if not (re.match(r"^[a-z]:\\", target_id) and re.match(r"^[a-z]:\\", scope_id)):
                return False
            return ntpath.commonpath([target_id, scope_id]) == scope_id
        return posixpath.commonpath([target_id, scope_id]) == scope_id
    if permission_type in {"network.http", "network.https"}:
        return target_id == scope_id
    return target_id == scope_id
