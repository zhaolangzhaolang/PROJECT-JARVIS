"""Typed resource canonicalization and fail-closed permission containment.

Lexical checks only: real executors must re-check physical paths at open time,
including symlinks/reparse points and TOCTOU. URL connection policy must also
check DNS results, private/loopback destinations and every redirect hop.
"""
from __future__ import annotations

import hashlib
import ntpath
import posixpath
import re
from urllib.parse import parse_qsl, quote, unquote, urlencode, urlsplit, urlunsplit

from jarvis_core.validation import CoreValidationError


_DRIVE = re.compile(r"^[A-Za-z]:[\\/]")
_WORKSPACE = re.compile(r"^workspace:(/.*)$", re.IGNORECASE)


def _fail(message: str) -> CoreValidationError:
    return CoreValidationError("RESOURCE_IDENTITY_INVALID", message)


def _safe_segments(path: str) -> list[str]:
    if "\x00" in path:
        raise _fail("NUL is not allowed in resource paths.")
    segments: list[str] = []
    for part in path.replace("\\", "/").split("/"):
        if part in {"", "."}:
            continue
        if part == "..":
            raise _fail("Parent traversal segments are not allowed.")
        if part.endswith((".", " ")):
            raise _fail("Windows ambiguous trailing dots or spaces are not allowed.")
        if re.match(r"^(CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(?:[.]|$)", part, re.I):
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
        return "/" + "/".join(_safe_segments(value))
    raise _fail("Filesystem paths must be absolute or use workspace:/ identity.")


def canonicalize_url(value: str) -> str:
    """Return a stable URL identity without persisting raw query values."""
    if not isinstance(value, str) or not value:
        raise _fail("URL resource must be a non-empty string.")
    try:
        parsed = urlsplit(value)
        scheme = parsed.scheme.lower()
        if scheme not in {"http", "https"} or not parsed.hostname:
            raise _fail("Only absolute HTTP(S) URLs are supported.")
        if parsed.username is not None or parsed.password is not None:
            raise _fail("URLs containing credentials are not allowed.")
        if parsed.fragment:
            raise _fail("URL fragments are not resource identity.")
        port = parsed.port
        host = parsed.hostname.encode("idna").decode("ascii").lower()
        if ":" in host and not host.startswith("["):
            host = "[" + host + "]"
        if port is not None and not ((scheme == "http" and port == 80) or (scheme == "https" and port == 443)):
            host += f":{port}"

        decoded_path = unquote(parsed.path or "/")
        if "\x00" in decoded_path or any(part == ".." for part in decoded_path.split("/")):
            raise _fail("URL path contains an invalid or traversal segment.")
        path = quote(posixpath.normpath(decoded_path), safe="/%:@!$&'()*+,;=-._~")
        if not path.startswith("/"):
            path = "/" + path

        pairs = sorted(parse_qsl(parsed.query, keep_blank_values=True))
        canonical_query = urlencode(pairs, doseq=True)
        # Query values can contain credentials/PII. Hash the exact normalized
        # query so approvals bind to it without persisting the raw values.
        query = ("query_sha256=" + hashlib.sha256(canonical_query.encode("utf-8")).hexdigest()) if pairs else ""
        return urlunsplit((scheme, host, path, query, ""))
    except CoreValidationError:
        raise
    except (ValueError, UnicodeError) as exc:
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
        is_drive_target = bool(re.match(r"^[a-z]:\\", target_id))
        is_drive_scope = bool(re.match(r"^[a-z]:\\", scope_id))
        if is_drive_target or is_drive_scope:
            if not (is_drive_target and is_drive_scope):
                return False
            return ntpath.commonpath([target_id, scope_id]) == scope_id
        return posixpath.commonpath([target_id, scope_id]) == scope_id
    if permission_type in {"network.http", "network.https"}:
        return target_id == scope_id
    return target_id == scope_id
