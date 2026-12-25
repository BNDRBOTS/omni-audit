"""Shared, side-effect-safe helpers for the operator scripts.

The helpers in this module deliberately do not import optional tokenizers or
perform network I/O.  Callers must explicitly authorize that separate step.
"""
from __future__ import annotations

import html
import json
import os
import re
import stat
import tempfile
from typing import Any

MAX_FILE_BYTES = 64 * 1024 * 1024


class AuditInputError(ValueError):
    """An input or output contract was violated."""


class TokenizerUnavailable(RuntimeError):
    """A requested tokenizer cannot be used without an unapproved side effect."""


def _path(value: os.PathLike[str] | str) -> str:
    try:
        filename = os.fsdecode(os.fspath(value))
    except TypeError:
        raise AuditInputError("path must be a string or path-like object") from None
    if not filename or "\0" in filename:
        raise AuditInputError("path must be non-empty and contain no NUL")
    return filename


def read_bytes(path: os.PathLike[str] | str, max_bytes: int = MAX_FILE_BYTES) -> bytes:
    """Read one regular file without following a final symlink or exceeding a bound."""
    if isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or max_bytes <= 0:
        raise ValueError("max_bytes must be a positive integer")
    filename = _path(path)
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(filename, flags)
    except OSError as exc:
        raise AuditInputError(f"cannot open input: {type(exc).__name__}") from None
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise AuditInputError("input must be a regular file")
        if info.st_size > max_bytes:
            raise AuditInputError("input exceeds the configured size bound")
        chunks: list[bytes] = []
        remaining = max_bytes + 1
        while remaining:
            chunk = os.read(fd, min(1024 * 1024, remaining))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        data = b"".join(chunks)
        if len(data) > max_bytes:
            raise AuditInputError("input exceeds the configured size bound")
        return data
    except AuditInputError:
        raise
    except OSError as exc:
        raise AuditInputError(f"cannot read input: {type(exc).__name__}") from None
    finally:
        try:
            os.close(fd)
        except OSError:
            pass


def read_text(path: os.PathLike[str] | str, max_bytes: int = MAX_FILE_BYTES) -> str:
    """Read strict UTF-8 text; malformed input is never silently replaced."""
    try:
        return read_bytes(path, max_bytes=max_bytes).decode("utf-8")
    except UnicodeDecodeError:
        raise AuditInputError("input is not valid UTF-8") from None


def _reject_symlink_components(filename: str) -> None:
    """Reject a symlink in any output path component, including ancestors."""
    current = os.path.abspath(filename)
    while True:
        if os.path.islink(current):
            raise AuditInputError("output path contains a symlink")
        parent = os.path.dirname(current)
        if parent == current:
            return
        current = parent


def ensure_within(path: os.PathLike[str] | str, root: os.PathLike[str] | str) -> str:
    """Return an absolute path only when its resolved location stays below root.

    Existing symlink components are rejected even when they point back inside
    the root; this keeps evidence and generated artifacts in their declared
    directories and makes symlink escape tests deterministic.
    """
    filename = os.path.abspath(_path(path))
    root_abs = os.path.abspath(_path(root))
    if os.path.islink(root_abs):
        raise AuditInputError("authorized root must not be a symlink")
    try:
        inside = os.path.commonpath((os.path.realpath(filename), os.path.realpath(root_abs))) == os.path.realpath(root_abs)
    except ValueError:
        inside = False
    if not inside:
        raise AuditInputError("output path escapes its authorized root")
    relative = os.path.relpath(filename, root_abs)
    current = root_abs
    for component in relative.split(os.sep):
        if component in ("", "."):
            continue
        current = os.path.join(current, component)
        if os.path.islink(current):
            raise AuditInputError("output path contains a symlink")
    _reject_symlink_components(filename)
    return filename


def paths_refer_to_same_file(first: os.PathLike[str] | str, second: os.PathLike[str] | str) -> bool:
    """Detect both lexical aliases and existing hard-link/symlink aliases."""
    a, b = _path(first), _path(second)
    if os.path.abspath(a) == os.path.abspath(b):
        return True
    try:
        return os.path.samefile(a, b)
    except (FileNotFoundError, OSError):
        return False


def write_bytes_atomic(path: os.PathLike[str] | str, data: bytes, *,
                       root: os.PathLike[str] | str | None = None) -> None:
    """Publish a complete file with os.replace, removing temporary files on error."""
    if not isinstance(data, bytes):
        raise TypeError("data must be bytes")
    if len(data) > MAX_FILE_BYTES:
        raise AuditInputError("output exceeds the configured size bound")
    filename = ensure_within(path, root) if root is not None else os.path.abspath(_path(path))
    _reject_symlink_components(filename)
    parent = os.path.dirname(filename) or "."
    mode = 0o644
    try:
        existing = os.lstat(filename)
        if not stat.S_ISREG(existing.st_mode):
            raise AuditInputError("output must be a regular file, not a symlink or special file")
        if existing.st_nlink > 1:
            raise AuditInputError("output must not be a hard link")
        mode = stat.S_IMODE(existing.st_mode)
    except OSError:
        pass
    try:
        os.makedirs(parent, exist_ok=True)
        fd, temporary = tempfile.mkstemp(prefix=".audit-", dir=parent)
    except OSError as exc:
        raise AuditInputError(f"cannot prepare output: {type(exc).__name__}") from None
    try:
        handle = os.fdopen(fd, "wb")
        fd = -1  # The file object now owns the descriptor.
        with handle:
            os.fchmod(handle.fileno(), mode)
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, filename)
    except (OSError, ValueError) as exc:
        raise AuditInputError(f"cannot publish output: {type(exc).__name__}") from None
    finally:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass
        try:
            os.unlink(temporary)
        except OSError:
            pass


def write_text_atomic(path: os.PathLike[str] | str, text: str, *,
                      root: os.PathLike[str] | str | None = None) -> None:
    if not isinstance(text, str):
        raise TypeError("text must be str")
    write_bytes_atomic(path, text.encode("utf-8"), root=root)


def _json_object_without_duplicates(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise AuditInputError("JSON object contains a duplicate key")
        result[key] = value
    return result


def _json_reject_constant(value):
    raise AuditInputError(f"JSON contains non-finite constant: {value}")


def load_json(path: os.PathLike[str] | str, max_bytes: int = MAX_FILE_BYTES) -> Any:
    try:
        return json.loads(
            read_text(path, max_bytes=max_bytes),
            object_pairs_hook=_json_object_without_duplicates,
            parse_constant=_json_reject_constant,
        )
    except json.JSONDecodeError:
        raise AuditInputError("input is not valid JSON") from None
    except RecursionError:
        raise AuditInputError("JSON nesting exceeds the supported bound") from None


def json_bytes(value: Any) -> bytes:
    try:
        return json.dumps(value, ensure_ascii=False, indent=1, allow_nan=False).encode("utf-8")
    except (TypeError, ValueError) as exc:
        raise AuditInputError(f"output is not JSON serializable: {type(exc).__name__}") from None


def write_json_atomic(path: os.PathLike[str] | str, value: Any, *,
                      root: os.PathLike[str] | str | None = None) -> None:
    write_bytes_atomic(path, json_bytes(value), root=root)


def write_files_atomic(files: dict, *, root: os.PathLike[str] | str | None = None) -> None:
    """Write a group of byte outputs, rolling back published files on error.

    Each individual replacement is atomic.  The group snapshot also restores
    the prior state when a later output fails, preventing a half-updated evidence
    ledger during ordinary I/O failures.
    """
    if not isinstance(files, dict):
        raise TypeError("files must be a path-to-bytes mapping")
    prepared = []
    seen: set[str] = set()
    for path, data in files.items():
        filename = ensure_within(path, root) if root is not None else os.path.abspath(_path(path))
        _reject_symlink_components(filename)
        if any(paths_refer_to_same_file(filename, existing) for existing in seen):
            raise AuditInputError("duplicate or aliased output path in atomic group")
        seen.add(filename)
        if not isinstance(data, bytes):
            raise TypeError("atomic group values must be bytes")
        if len(data) > MAX_FILE_BYTES:
            raise AuditInputError("atomic group output exceeds the configured size bound")
        snapshot = None
        mode = None
        try:
            info = os.lstat(filename)
            if not stat.S_ISREG(info.st_mode):
                raise AuditInputError("atomic group output must be a regular file")
            if info.st_nlink > 1:
                raise AuditInputError("atomic group output must not be a hard link")
            if info.st_size > MAX_FILE_BYTES:
                raise AuditInputError("existing output exceeds the snapshot bound")
            snapshot = read_bytes(filename, max_bytes=MAX_FILE_BYTES)
            mode = stat.S_IMODE(info.st_mode)
        except FileNotFoundError:
            pass
        except AuditInputError:
            raise
        except OSError as exc:
            raise AuditInputError(f"cannot snapshot output: {type(exc).__name__}") from None
        prepared.append((filename, data, snapshot, mode))

    published = []
    try:
        for filename, data, _, _ in prepared:
            write_bytes_atomic(filename, data, root=root)
            published.append(filename)
    except BaseException as exc:  # noqa: BLE001 - rollback must cover interrupts too
        rollback_errors = []
        for filename, _, snapshot, mode in reversed([
            item for item in prepared if item[0] in published
        ]):
            try:
                if snapshot is None:
                    try:
                        os.unlink(filename)
                    except FileNotFoundError:
                        pass
                else:
                    write_bytes_atomic(filename, snapshot, root=root)
                    if mode is not None:
                        os.chmod(filename, mode)
            except OSError as rollback_exc:
                rollback_errors.append(type(rollback_exc).__name__)
            except AuditInputError as rollback_exc:
                rollback_errors.append(type(rollback_exc).__name__)
        if rollback_errors:
            raise AuditInputError(f"atomic group rollback failed: {rollback_errors}") from None
        if not isinstance(exc, Exception):
            raise
        raise AuditInputError(f"atomic group write failed: {type(exc).__name__}") from None


def tokenizer_encoder(name: str, *, allow_network: bool = False):
    """Load tiktoken lazily, never downloading data unless explicitly authorized.

    tiktoken downloads its BPE data on a cache miss.  The operator scripts are
    read-only by default, so an uncached encoding is reported as BLOCKED rather
    than causing an implicit network request.
    """
    if not isinstance(name, str) or not name:
        raise ValueError("tokenizer name must be a non-empty string")
    try:
        import tiktoken
    except ImportError:
        raise TokenizerUnavailable("tiktoken is not installed") from None
    if not allow_network and os.environ.get("OMNI_ALLOW_TIKTOKEN_NETWORK") != "1":
        raise TokenizerUnavailable(
            f"{name} is not cached; set OMNI_ALLOW_TIKTOKEN_NETWORK=1 to authorize download"
        )
    try:
        return tiktoken.get_encoding(name)
    except Exception as exc:  # noqa: BLE001 - third-party loaders have varied failures
        # Do not copy exception text into reports: it can contain URLs, paths,
        # credentials, or other untrusted input.
        raise TokenizerUnavailable(f"{name} could not be loaded ({type(exc).__name__})") from None


_SECRET_PATTERNS = (
    re.compile(
        r"(?i)\b(api[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?secret|password|passwd|secret)"
        r"(\s*[:=]\s*)([\"']?)[^\s,\"'}]+"
    ),
    re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]+"),
    re.compile(r"\b(?:sk|ghp|github_pat|AKIA|ASIA)[A-Za-z0-9_-]{8,}\b"),
)


def redact_secrets(value: Any) -> str:
    """Conservatively redact common credential shapes before rendering text."""
    text = str(value)
    for index, pattern in enumerate(_SECRET_PATTERNS):
        if index == 0:
            text = pattern.sub(lambda m: f"{m.group(1)}{m.group(2)}[REDACTED]", text)
        elif index == 1:
            text = pattern.sub("Bearer [REDACTED]", text)
        else:
            text = pattern.sub("[REDACTED]", text)
    return text


def redact_structure(value: Any) -> Any:
    """Recursively redact string values before serializing untrusted evidence."""
    if isinstance(value, str):
        return redact_secrets(value)
    if isinstance(value, list):
        return [redact_structure(item) for item in value]
    if isinstance(value, tuple):
        return tuple(redact_structure(item) for item in value)
    if isinstance(value, dict):
        # Keys in the emitted schemas are fixed field names.  Preserve them so
        # redaction cannot collide and silently drop evidence; redact every
        # untrusted string value instead.
        return {key: redact_structure(item) for key, item in value.items()}
    return value


def markdown_cell(value: Any) -> str:
    """Make an untrusted value safe for one Markdown table cell."""
    text = html.escape(redact_secrets(value), quote=False)
    text = (
        text.replace("\\", "\\\\")
        .replace("|", "\\|")
        .replace("`", "&#96;")
        .replace("\r\n", "<br>")
        .replace("\r", "<br>")
        .replace("\n", "<br>")
    )
    return "".join(
        f"&#{ord(char)};" if ord(char) < 32 or ord(char) == 127 else char
        for char in text
    )
