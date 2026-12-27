"""XTT v1.4.0 -- Extended Attribute Triage Tool.

XTT inventories extended attributes on macOS and Linux for DFIR triage. All
filesystem metadata and attribute data are treated as hostile evidence, and the
implementation is written to hold four properties:

* Every value that reaches the terminal or the CSV is neutralized first --
  control characters, non-printable separators, and surrogate escapes from
  undecodable filenames alike. Sanitizing surrogates also keeps a bad filename
  from raising ``UnicodeEncodeError`` mid-export and leaving a partial report.
* Attribute buffers and rendering have explicit budgets. Traversal is streaming. Parsed binary plists in
  particular are rendered under an explicit node/depth/output budget: plistlib
  deduplicates shared object references, so a 108 KiB attribute can be parsed
  cheaply and still expand to gigabytes under ``repr()``.
* Coverage is never overstated. Attributes too large to store are still read
  transiently so content rules run against real bytes, and entries deliberately
  not scanned (symlinks, non-regular files) are reported rather than counted as
  examined.
* Evidence descriptors are read-only. Reports use a verified, pinned parent
  directory outside the evidence tree. Use read-only evidence and a trusted
  report directory for forensic acquisition; live filesystems may change.
"""

import argparse
import csv
import ctypes
import errno
import hashlib
import json
import math
import os
import plistlib
import stat
import struct
import sys
import time
from collections import Counter


VERSION = "1.4.0"

RED = "\033[31m"
YELLOW = "\033[33m"
MAGENTA = "\033[35m"
CYAN = "\033[36m"
WHITE = "\033[97m"
GRAY = "\033[90m"
RESET = "\033[0m"

# Static banner data. Evidence never enters the banner renderer.
_BANNER_GLYPHS = {
    "X": ["11000011",
          "11100111",
          "01111110",
          "00111100",
          "01111110",
          "11100111",
          "11000011"],
    "T": ["11111111",
          "11111111",
          "00111100",
          "00111100",
          "00111100",
          "00111100",
          "00111100"],
}
_BANNER_FILL = "██"
_BANNER_SHADOW = "░░"
_BANNER_EMPTY = "  "

# Resource limits are deliberately fixed so hostile evidence cannot request
# unbounded allocations. Values above MAX_EA_SIZE are reported but not stored.
MAX_EA_SIZE = 10 * 1024 * 1024
MAX_EA_DETECT_SIZE = 64 * 1024 * 1024
MAX_XATTR_LIST_SIZE = 1024 * 1024
MAX_PLIST_SIZE = 1024 * 1024
MAX_CONTENT_CHARS = 20 * 1024 * 1024
MAX_TOTAL_VALUE_BYTES = 128 * 1024 * 1024
MAX_RESULTS = 100_000
MAX_FILES = 1_000_000
MAX_DIRECTORIES = 100_000
MAX_ENTRIES = 2_000_000
MAX_TRAVERSAL_DEPTH = 64
MAX_SCAN_ERRORS = 10_000
MAX_QUARANTINE_HEX_CHARS = 32
MAX_ENTROPY_SAMPLE_BYTES = 4 * 1024 * 1024
XATTR_RETRIES = 3

# plistlib deduplicates shared object references, so parsing is cheap while
# rendering is not. These budgets bound the rendered form, not the input size.
MAX_PLIST_RENDER_CHARS = 256 * 1024
MAX_PLIST_NODES = 50_000
MAX_PLIST_DEPTH = 32
MAX_PLIST_LEAF_CHARS = 256
MAX_PLIST_LEAF_BYTES = 128

# A single attribute value may legitimately be megabytes long. Terminal output
# is truncated for display only; --write still receives the bounded full value.
MAX_RENDER_CONTENT_CHARS = 4096
MAX_BINARY_PREVIEW_BYTES = 256
MAX_BINARY_PREVIEW_CHARS = 50

QUARANTINE_FLAGS = {
    0x0001: "DOWNLOAD",
    0x0002: "SANDBOXED",
    0x0004: "HARD",
    0x0040: "USER_APPROVED",
}

_PRIVILEGED_LINUX_NAMESPACES = ("trusted.", "security.")
_SUSPICIOUS_KEY_SUBSTRINGS = (
    "payload",
    "loader",
    "shell",
    "exec",
    "backdoor",
    "implant",
    "stage",
    "beacon",
    "c2",
)
_WATCH_KEYS = frozenset({"user.ai", "user.payload", "user.data"})
_EXECUTABLE_MAGICS = (
    (b"\x7fELF", "ELF binary"),
    (b"MZ", "PE/DOS binary"),
    (b"\xcf\xfa\xed\xfe", "Mach-O 64 (LE)"),
    (b"\xce\xfa\xed\xfe", "Mach-O 32 (LE)"),
    (b"\xca\xfe\xba\xbe", "Mach-O universal/FAT"),
    (b"#!/", "script shebang"),
)

scan_errors = []
# Deliberate policy skips are tracked apart from failures: they must be
# disclosed so coverage is never overstated, but a symlink in the tree is not
# a scan error and must not drain the meaning of a nonzero exit status.
skipped_entries = []
_dropped_scan_errors = 0
_dropped_skipped_entries = 0
_last_files_scanned = 0
_last_directories_scanned = 0
_directories_seen = 0
_entries_seen = 0
_files_seen = 0
_resource_limit_reached = False
_xattr_backend = None


class XattrLimitError(OSError):
    """Raised when an extended-attribute metadata list exceeds its limit."""


class SkippedEntry(OSError):
    """Raised when an entry is deliberately not scanned.

    Skips are recorded rather than swallowed. A forensic tool must never imply
    it examined an object it declined to open.
    """


class _BudgetExceeded(Exception):
    """Internal signal that a bounded render ran out of budget."""


class _RenderBudget:
    """Character, node, and depth budget for rendering hostile structures."""

    __slots__ = ("chars", "nodes", "exceeded")

    def __init__(self, chars, nodes):
        self.chars = chars
        self.nodes = nodes
        self.exceeded = False

    def spend(self, text):
        self.chars -= len(text)
        if self.chars < 0:
            self.exceeded = True
            raise _BudgetExceeded()
        return text

    def visit(self):
        self.nodes -= 1
        if self.nodes < 0:
            self.exceeded = True
            raise _BudgetExceeded()


class LibcXattrBackend:
    """Bounded, file-descriptor-based xattr reader for macOS and Linux."""

    def __init__(self):
        self.libc = ctypes.CDLL(None, use_errno=True)
        self.is_macos = sys.platform == "darwin"
        if not self.is_macos and not sys.platform.startswith("linux"):
            raise RuntimeError("XTT supports extended attributes on macOS and Linux only")

        self._flistxattr = self.libc.flistxattr
        self._fgetxattr = self.libc.fgetxattr
        if self.is_macos:
            self._flistxattr.argtypes = [
                ctypes.c_int,
                ctypes.c_void_p,
                ctypes.c_size_t,
                ctypes.c_int,
            ]
            self._fgetxattr.argtypes = [
                ctypes.c_int,
                ctypes.c_char_p,
                ctypes.c_void_p,
                ctypes.c_size_t,
                ctypes.c_uint32,
                ctypes.c_int,
            ]
        else:
            self._flistxattr.argtypes = [ctypes.c_int, ctypes.c_void_p, ctypes.c_size_t]
            self._fgetxattr.argtypes = [
                ctypes.c_int,
                ctypes.c_char_p,
                ctypes.c_void_p,
                ctypes.c_size_t,
            ]
        self._flistxattr.restype = ctypes.c_ssize_t
        self._fgetxattr.restype = ctypes.c_ssize_t

    @staticmethod
    def _raise_last_error():
        error_number = ctypes.get_errno() or errno.EIO
        raise OSError(error_number, os.strerror(error_number))

    def _list_call(self, file_descriptor, buffer, size):
        ctypes.set_errno(0)
        if self.is_macos:
            result = self._flistxattr(file_descriptor, buffer, size, 0)
        else:
            result = self._flistxattr(file_descriptor, buffer, size)
        if result < 0:
            self._raise_last_error()
        return result

    def _get_call(self, file_descriptor, name, buffer, size):
        ctypes.set_errno(0)
        if self.is_macos:
            result = self._fgetxattr(file_descriptor, name, buffer, size, 0, 0)
        else:
            result = self._fgetxattr(file_descriptor, name, buffer, size)
        if result < 0:
            self._raise_last_error()
        return result

    def list_names(self, file_descriptor):
        for _ in range(XATTR_RETRIES):
            required = self._list_call(file_descriptor, None, 0)
            if required == 0:
                return []
            if required > MAX_XATTR_LIST_SIZE:
                raise XattrLimitError(
                    errno.E2BIG,
                    "extended-attribute name list exceeds {} bytes".format(
                        MAX_XATTR_LIST_SIZE
                    ),
                )
            buffer = ctypes.create_string_buffer(required)
            try:
                received = self._list_call(file_descriptor, buffer, required)
            except OSError as exc:
                if exc.errno == errno.ERANGE:
                    continue
                raise
            return [name for name in buffer.raw[:received].split(b"\0") if name]
        raise OSError(errno.EAGAIN, "extended-attribute list changed repeatedly")

    def read_value(self, file_descriptor, name):
        """Return (value, size, stored).

        ``stored`` is False when the value exceeded MAX_EA_SIZE and was read
        only to run detection. Neither the platform's ``fgetxattr`` nor a
        short buffer supports a partial read (both return ERANGE), so an
        oversized value is either read whole and discarded or not read at all.
        """
        for _ in range(XATTR_RETRIES):
            required = self._get_call(file_descriptor, name, None, 0)
            if required > MAX_EA_DETECT_SIZE:
                return None, required, False
            if required == 0:
                return b"", 0, True
            buffer = ctypes.create_string_buffer(required)
            try:
                received = self._get_call(file_descriptor, name, buffer, required)
            except OSError as exc:
                if exc.errno == errno.ERANGE:
                    continue
                raise
            return buffer.raw[:received], received, received <= MAX_EA_SIZE
        raise OSError(errno.EAGAIN, "extended attribute changed repeatedly")


def get_xattr_backend():
    global _xattr_backend
    if _xattr_backend is None:
        _xattr_backend = LibcXattrBackend()
    return _xattr_backend


def reset_scan_state():
    global _dropped_scan_errors, _dropped_skipped_entries
    global _last_files_scanned, _files_seen, _resource_limit_reached
    global _last_directories_scanned, _directories_seen, _entries_seen
    scan_errors.clear()
    skipped_entries.clear()
    _dropped_scan_errors = 0
    _dropped_skipped_entries = 0
    _last_files_scanned = 0
    _last_directories_scanned = 0
    _directories_seen = 0
    _entries_seen = 0
    _files_seen = 0
    _resource_limit_reached = False


def record_scan_error(path, attribute, operation, exc):
    global _dropped_scan_errors
    error = {
        "file_path": os.fsdecode(path),
        "attribute_key": os.fsdecode(attribute) if attribute else "",
        "operation": str(operation),
        "error": "{}: {}".format(type(exc).__name__, exc),
    }
    if len(scan_errors) < MAX_SCAN_ERRORS:
        scan_errors.append(error)
    else:
        _dropped_scan_errors += 1


def calculate_entropy(data):
    if not data:
        return 0
    data_len = len(data)
    entropy = 0.0
    for count in Counter(data).values():
        probability = count / data_len
        entropy -= probability * math.log2(probability)
    return round(entropy, 2)


def _escape_nonprintable_characters(text):
    return "".join(
        char if char.isprintable() else "[U+{:04X}]".format(ord(char))
        for char in text
    )


def sanitize_for_terminal(value):
    """Neutralize control characters in every untrusted terminal field."""
    text = str(value)
    # str.isprintable() is a C-level check that is False for every category-C
    # character, so the common clean-string case skips the per-character scan.
    if text.isprintable():
        return text
    return _escape_nonprintable_characters(text)


def sanitize_for_csv(value):
    """Neutralize control characters, then force formula-like text to stay literal.

    Escaping runs first for two reasons: the CSV is the artifact analysts later
    cat/grep/less, so ANSI sequences must not survive into it, and surrogate
    escapes from os.fsdecode() would otherwise raise UnicodeEncodeError when the
    row is written to a UTF-8 handle.
    """
    text = str(value)
    if not text.isprintable():
        text = _escape_nonprintable_characters(text)
    index = 0
    while index < len(text) and text[index].isspace():
        index += 1
    if text[index : index + 1] in ("=", "+", "-", "@"):
        return "'" + text
    return text


def _bounded_content(text):
    if len(text) <= MAX_CONTENT_CHARS:
        return text
    omitted = len(text) - MAX_CONTENT_CHARS
    return "{}[TRUNCATED: {} characters omitted]".format(
        text[:MAX_CONTENT_CHARS], omitted
    )


def parse_quarantine(raw_value):
    """Decode a bounded com.apple.quarantine value without large integer parsing."""
    try:
        decoded = raw_value.decode("utf-8").strip()
    except UnicodeDecodeError:
        return "[QUARANTINE RAW] HEX:{}".format(raw_value.hex())

    parts = decoded.split(";", 3)
    if len(parts) < 2:
        return decoded

    flags_field = parts[0]
    timestamp_field = parts[1]
    if (
        len(flags_field) > MAX_QUARANTINE_HEX_CHARS
        or len(timestamp_field) > MAX_QUARANTINE_HEX_CHARS
    ):
        return "[QUARANTINE INVALID] numeric field exceeds parsing limit | HEX:{}".format(
            raw_value.hex())

    # Numeric fields are unsigned hexadecimal, never signed Python integers.
    # Keep the complete original bytes when structured decoding is rejected.
    digits = "0123456789abcdefABCDEF"
    if (not flags_field or any(char not in digits for char in flags_field)
            or any(char not in digits for char in timestamp_field)):
        return "[QUARANTINE INVALID] expected unsigned hexadecimal fields | HEX:{}".format(
            raw_value.hex())
    flags_raw = int(flags_field, 16)

    flag_names = [
        name for bit, name in QUARANTINE_FLAGS.items() if flags_raw & bit
    ]
    flag_text = "|".join(flag_names) if flag_names else "NONE"

    timestamp_text = timestamp_field
    if timestamp_field:
        try:
            timestamp = int(timestamp_field, 16)
            timestamp_text = time.strftime(
                "%Y-%m-%dT%H:%M:%SZ", time.gmtime(timestamp)
            )
        except (OSError, OverflowError, ValueError):
            pass

    agent = parts[2] if len(parts) > 2 else ""
    identifier = parts[3] if len(parts) > 3 else ""
    return (
        "[QUARANTINE] flags={} ({}) | ts={} | agent={} | uuid={}".format(
            flag_text, flags_field, timestamp_text, agent, identifier
        )
    )


def _render_plist(obj, budget, depth=0):
    """Render a parsed plist under a hard node, depth, and output budget.

    plistlib resolves repeated object references to the same Python object, so
    parsing stays cheap while repr() re-expands every reference. Rendering must
    therefore be bounded independently of the input size.
    """
    budget.visit()
    if depth > MAX_PLIST_DEPTH:
        budget.exceeded = True
        return budget.spend("[DEPTH LIMIT]")

    if isinstance(obj, dict):
        rendered = []
        for key, value in obj.items():
            rendered.append(
                "{}: {}".format(
                    _render_plist(key, budget, depth + 1),
                    _render_plist(value, budget, depth + 1),
                )
            )
        budget.spend("{}" + ", " * max(len(rendered) - 1, 0))
        return "{" + ", ".join(rendered) + "}"

    if isinstance(obj, (list, tuple)):
        rendered = [_render_plist(item, budget, depth + 1) for item in obj]
        budget.spend("[]" + ", " * max(len(rendered) - 1, 0))
        return "[" + ", ".join(rendered) + "]"

    if isinstance(obj, (bytes, bytearray)):
        head = bytes(obj[:MAX_PLIST_LEAF_BYTES])
        suffix = "..." if len(obj) > len(head) else ""
        budget.exceeded |= bool(suffix)
        return budget.spend("<{}{}>".format(head.hex(), suffix))

    if isinstance(obj, str):
        # Slice before repr() so a large leaf is never fully materialized.
        if len(obj) > MAX_PLIST_LEAF_CHARS:
            budget.exceeded = True
            return budget.spend(repr(obj[:MAX_PLIST_LEAF_CHARS]) + "...")
        return budget.spend(repr(obj))

    text = repr(obj)
    if len(text) > MAX_PLIST_LEAF_CHARS:
        budget.exceeded = True
        text = text[:MAX_PLIST_LEAF_CHARS] + "..."
    return budget.spend(text)


def _validate_binary_plist(raw):
    """Bound trailer-driven parser work before handing bytes to plistlib."""
    if len(raw) < 40:
        raise ValueError("short binary plist")
    offset_size, ref_size, count, top, table = struct.unpack(
        ">6xBBQQQ", raw[-32:]
    )
    if offset_size not in (1, 2, 4, 8) or ref_size not in (1, 2, 4, 8):
        raise ValueError("invalid binary plist widths")
    if not 0 < count <= MAX_PLIST_NODES or top >= count:
        raise ValueError("binary plist object count exceeds budget")
    if table < 8 or table + count * offset_size > len(raw) - 32:
        raise ValueError("invalid binary plist offset table")
    offsets = raw[table:table + count * offset_size]
    for index in range(0, len(offsets), offset_size):
        offset = int.from_bytes(offsets[index:index + offset_size], "big")
        if not 8 <= offset < table:
            raise ValueError("invalid binary plist object offset")


def decode_ea_content(attr_name, raw_value, return_status=False, return_format=False):
    """Decode evidence and optionally return a separate, trusted status field."""
    def finish(text, status="complete", content_format="text"):
        if len(text) > MAX_CONTENT_CHARS:
            text = _bounded_content(text)
            status = "content_truncated"
        if return_format:
            return text, status, content_format
        return (text, status) if return_status else text

    if attr_name == "com.apple.quarantine":
        return finish(parse_quarantine(raw_value))

    if raw_value.startswith(b"bplist00") and len(raw_value) <= MAX_PLIST_SIZE:
        try:
            _validate_binary_plist(raw_value)
            parsed = plistlib.loads(raw_value, fmt=plistlib.FMT_BINARY)
            budget = _RenderBudget(MAX_PLIST_RENDER_CHARS, MAX_PLIST_NODES)
            rendered = _render_plist(parsed, budget)
            if budget.exceeded:
                return finish("[BPLIST TRUNCATED] " + rendered, "plist_truncated")
            return finish("[BPLIST] " + rendered)
        except _BudgetExceeded:
            return finish("[BPLIST TRUNCATED] structure exceeds render budget",
                          "plist_truncated")
        except Exception:
            # Invalid/unrenderable plists remain visible as literal bytes below.
            pass

    # A NUL-bearing byte sequence can pass UTF-8 decoding while still being
    # binary metadata. Preserve its bytes as hex instead of flooding the table
    # with escaped NUL characters. Structured decoders above keep their own view.
    if b"\x00" in raw_value:
        return finish("HEX:" + raw_value.hex(), content_format="hex")
    try:
        return finish(raw_value.decode("utf-8"))
    except UnicodeDecodeError:
        return finish("HEX:" + raw_value.hex(), content_format="hex")


def binary_ascii_preview(raw_value):
    """Return separate HEX/ASCII preview fields, never evidence-driven newlines.

    Inspect a bounded prefix only. Keep readable ASCII runs, including MZ/PE
    markers, and omit binary gaps rather than printing pages of dots. This is
    a lossy display preview, never an alternate evidence representation.
    """
    window = raw_value[:MAX_BINARY_PREVIEW_BYTES]
    runs = []
    run = []
    start = 0

    def flush():
        text = "".join(run)
        if len(text) >= 4 or text in ("MZ", "PE") or (start == 0 and len(text) >= 2):
            runs.append(text)
        run.clear()

    for index, byte in enumerate(window):
        if 32 <= byte <= 126:
            if not run:
                start = index
            run.append(chr(byte))
        else:
            flush()
    flush()
    text = " | ".join(runs)
    ascii_truncated = len(text) > MAX_BINARY_PREVIEW_CHARS
    text = text[:MAX_BINARY_PREVIEW_CHARS]
    hex_head = raw_value[:(MAX_BINARY_PREVIEW_CHARS + 1) // 2].hex()
    hex_suffix = "..." if len(raw_value) * 2 > MAX_BINARY_PREVIEW_CHARS else ""
    ascii_suffix = "..." if ascii_truncated else ""
    return (
        "HEX: " + (hex_head[:MAX_BINARY_PREVIEW_CHARS] + hex_suffix if hex_head else "<none>"),
        "ASCII: " + (text + ascii_suffix if text else "<none>"),
    )


def detect_findings(attr_name, raw_value):
    """Apply bounded T1564.014 triage rules without regex evaluation."""
    findings = []
    name_lower = (attr_name or "").lower()

    for namespace in (_PRIVILEGED_LINUX_NAMESPACES if sys.platform.startswith("linux") else ()):
        if name_lower.startswith(namespace):
            findings.append(
                "NS-INFO: namespace '{}'; may be legitimate security metadata".format(namespace.rstrip("."))
            )
            break

    if name_lower in _WATCH_KEYS:
        findings.append("WATCH-KEY: project watch list; validate against investigation context")

    for token in _SUSPICIOUS_KEY_SUBSTRINGS:
        if token in name_lower:
            findings.append("SUSP-KEY: key contains '{}'".format(token))
            break

    if isinstance(raw_value, (bytes, bytearray)):
        prefix = bytes(raw_value[:4])
        for magic, label in _EXECUTABLE_MAGICS:
            if prefix.startswith(magic):
                findings.append("EXEC-MAGIC: value begins with {}".format(label))
                break

    return findings


def _open_flags():
    flags = os.O_RDONLY
    flags |= getattr(os, "O_CLOEXEC", 0)
    flags |= getattr(os, "O_NOFOLLOW", 0)
    flags |= getattr(os, "O_NONBLOCK", 0)
    return flags


def _open_verified(path, dir_fd=None, allow_directory=False):
    """Open a path as a verified regular file (or directory) without following links."""
    stat_kwargs = {"follow_symlinks": False}
    open_kwargs = {}
    if dir_fd is not None:
        stat_kwargs["dir_fd"] = dir_fd
        open_kwargs["dir_fd"] = dir_fd

    before = os.stat(path, **stat_kwargs)
    if stat.S_ISLNK(before.st_mode):
        raise SkippedEntry(errno.ELOOP, "symbolic link not scanned")
    if not stat.S_ISREG(before.st_mode) and not (
        allow_directory and stat.S_ISDIR(before.st_mode)
    ):
        # Opening device nodes on a live system has side effects (watchdogs
        # arm, tape devices rewind), so non-regular files are never opened.
        raise SkippedEntry(
            errno.EINVAL,
            "non-regular file not scanned (mode {:#o})".format(
                stat.S_IFMT(before.st_mode)
            ),
        )

    flags = _open_flags()
    if stat.S_ISDIR(before.st_mode):
        flags |= os.O_DIRECTORY
    file_descriptor = os.open(path, flags, **open_kwargs)
    try:
        after = os.fstat(file_descriptor)
        if (before.st_dev, before.st_ino) != (after.st_dev, after.st_ino):
            raise OSError(errno.ESTALE, "file identity changed while opening")
        return file_descriptor, after
    except Exception:
        os.close(file_descriptor)
        raise


def record_skipped_entry(path, exc):
    global _dropped_skipped_entries
    entry = {
        "file_path": os.fsdecode(path),
        "reason": "{}".format(exc),
    }
    if len(skipped_entries) < MAX_SCAN_ERRORS:
        skipped_entries.append(entry)
    else:
        _dropped_skipped_entries += 1


def _record_open_failure(display_path, exc):
    """Record every unscanned entry so scan coverage is never overstated."""
    if isinstance(exc, SkippedEntry):
        record_skipped_entry(display_path, exc)
    else:
        record_scan_error(display_path, None, "open file", exc)


def _process_open_file(
    file_descriptor,
    file_stat,
    display_path,
    calc_entropy=False,
    skew_threshold_days=None,
    run_detect=False,
):
    results = []
    stored_bytes = 0
    readable_mtime = "N/A"
    is_skewed = False
    if skew_threshold_days is not None:
        try:
            readable_mtime = time.strftime(
                "%Y-%m-%dT%H:%M:%SZ", time.gmtime(file_stat.st_mtime)
            )
            age_seconds = time.time() - file_stat.st_mtime
            is_skewed = age_seconds < (skew_threshold_days * 86400)
        except (OSError, OverflowError, ValueError) as exc:
            record_scan_error(display_path, None, "decode file mtime", exc)

    try:
        backend = get_xattr_backend()
        names = backend.list_names(file_descriptor)
    except (OSError, RuntimeError) as exc:
        record_scan_error(display_path, None, "list attributes", exc)
        return results

    for name_bytes in names:
        if len(results) >= MAX_RESULTS:
            record_scan_error(
                display_path,
                None,
                "process attributes",
                XattrLimitError(errno.E2BIG, "per-file result-count limit reached"),
            )
            _set_resource_limit()
            break
        attr_name = os.fsdecode(name_bytes)
        binary_preview = None
        try:
            raw_value, value_size, stored = backend.read_value(
                file_descriptor, name_bytes
            )
        except OSError as exc:
            record_scan_error(display_path, attr_name, "read attribute", exc)
            continue

        if raw_value is None:
            # Beyond MAX_EA_DETECT_SIZE nothing is read, so the detection gap is
            # declared in the output rather than passing an empty value to the
            # rules and silently reporting "no findings".
            content_status = "not_read"
            content = (
                "[!] EA TOO LARGE ({} bytes, not read; content rules not applied)"
            ).format(value_size)
            entropy_score = "N/A"
            findings = detect_findings(attr_name, None) if run_detect else []
        elif not stored:
            content_status = "not_stored"
            # Read transiently for detection only, then discarded unstored.
            entropy_score = (
                calculate_entropy(raw_value[:MAX_ENTROPY_SAMPLE_BYTES])
                if calc_entropy
                else "N/A"
            )
            findings = detect_findings(attr_name, raw_value) if run_detect else []
            content = (
                "[!] EA TOO LARGE ({} bytes, not stored; content rules {}; entropy {})"
            ).format(
                value_size, "applied" if run_detect else "disabled",
                "sampled over first {} bytes".format(
                    min(value_size, MAX_ENTROPY_SAMPLE_BYTES)) if calc_entropy else "disabled",
            )
            raw_value = None
        else:
            entropy_score = calculate_entropy(raw_value) if calc_entropy else "N/A"
            content, content_status, content_format = decode_ea_content(
                attr_name, raw_value, return_format=True)
            if content_format == "hex":
                binary_preview = binary_ascii_preview(raw_value)
            findings = detect_findings(attr_name, raw_value) if run_detect else []

        stored_size = (len(raw_value) if raw_value is not None else 0) + sys.getsizeof(
            content
        )
        if binary_preview is not None:
            stored_size += sys.getsizeof(binary_preview) + sum(
                sys.getsizeof(field) for field in binary_preview)
        if stored_bytes + stored_size > MAX_TOTAL_VALUE_BYTES:
            record_scan_error(
                display_path,
                attr_name,
                "process attribute",
                XattrLimitError(errno.E2BIG, "per-file stored-byte limit reached"),
            )
            _set_resource_limit()
            break

        results.append(
            {
                "file_path": os.fsdecode(display_path),
                "attribute_key": attr_name,
                "content": content,
                "entropy": entropy_score,
                "is_high_entropy": isinstance(entropy_score, float)
                and entropy_score > 7,
                "is_skewed": is_skewed,
                "mtime": readable_mtime,
                "detections": "; ".join(findings),
                "is_detected": any(not item.startswith("NS-INFO:") for item in findings),
                "entry_type": "directory" if stat.S_ISDIR(file_stat.st_mode) else "file",
                "value_size": value_size,
                "content_status": content_status,
                "_stored_size": stored_size,
                "_value_size": value_size,
                "_binary_preview": binary_preview,
            }
        )
        stored_bytes += stored_size
    return results


def process_file(
    path, calc_entropy=False, skew_threshold_days=None, run_detect=False
):
    """Securely process a single path using one verified file descriptor."""
    global _last_files_scanned
    try:
        file_descriptor, file_stat = _open_verified(path)
    except OSError as exc:
        _record_open_failure(path, exc)
        return []

    _last_files_scanned += 1
    try:
        return _process_open_file(
            file_descriptor,
            file_stat,
            path,
            calc_entropy,
            skew_threshold_days,
            run_detect,
        )
    finally:
        os.close(file_descriptor)


def _process_file_at(
    name,
    directory_fd,
    display_path,
    calc_entropy=False,
    skew_threshold_days=None,
    run_detect=False,
):
    global _last_files_scanned
    try:
        file_descriptor, file_stat = _open_verified(name, dir_fd=directory_fd)
    except OSError as exc:
        _record_open_failure(display_path, exc)
        return []

    _last_files_scanned += 1
    try:
        return _process_open_file(
            file_descriptor,
            file_stat,
            display_path,
            calc_entropy,
            skew_threshold_days,
            run_detect,
        )
    finally:
        os.close(file_descriptor)


def collect_results(
    target, is_dir, calc_entropy=False, skew_threshold_days=None, run_detect=False,
    expected_identity=None,
):
    """Stream a depth-first walk through verified descriptors, with explicit limits."""
    global _files_seen, _entries_seen, _directories_seen, _last_directories_scanned
    results = []
    total_value_bytes = 0
    stop = False

    def limit(path, message):
        record_scan_error(path, None, "resource limit", XattrLimitError(errno.E2BIG, message))
        _set_resource_limit()

    def accept_entries(path, entries):
        nonlocal total_value_bytes, stop
        for entry in entries:
            size = entry.get("_stored_size", 0)
            if len(results) >= MAX_RESULTS or total_value_bytes + size > MAX_TOTAL_VALUE_BYTES:
                limit(path, "global result-count or stored-byte limit reached")
                stop = True
                return
            results.append(entry)
            total_value_bytes += size

    def check_identity(info):
        if expected_identity is not None and (info.st_dev, info.st_ino) != expected_identity:
            raise OSError(errno.ESTALE, "target identity changed after validation")

    if not is_dir:
        _files_seen = _entries_seen = 1
        fd = None
        try:
            fd, info = _open_verified(target)
            check_identity(info)
            global _last_files_scanned
            _last_files_scanned += 1
            accept_entries(target, _process_open_file(
                fd, info, target, calc_entropy, skew_threshold_days, run_detect))
        except OSError as exc:
            _record_open_failure(target, exc)
        finally:
            if fd is not None:
                os.close(fd)
        return results

    root_fd = None
    try:
        root_fd, root_stat = _open_verified(target, allow_directory=True)
        if not stat.S_ISDIR(root_stat.st_mode):
            raise NotADirectoryError(errno.ENOTDIR, "target is not a directory")
        check_identity(root_stat)
    except OSError as exc:
        if root_fd is not None:
            os.close(root_fd)
        record_scan_error(target, None, "open directory", exc)
        return results

    # Each stack frame holds one streaming iterator and one directory descriptor.
    # No per-directory filename list and no Python recursion are used.
    stack = []
    try:
        _directories_seen = _entries_seen = _last_directories_scanned = 1
        accept_entries(target, _process_open_file(
            root_fd, root_stat, target, calc_entropy, skew_threshold_days, run_detect))
        iterator = os.scandir(root_fd)
        stack.append((root_fd, iterator, target, 0))
        root_fd = None  # Ownership transferred to the stack.
        while stack and not stop:
            directory_fd, iterator, display_root, depth = stack[-1]
            try:
                entry = next(iterator)
            except StopIteration:
                iterator.close()
                os.close(directory_fd)
                stack.pop()
                continue
            except OSError as exc:
                record_scan_error(display_root, None, "enumerate directory", exc)
                iterator.close()
                os.close(directory_fd)
                stack.pop()
                continue
            display_path = os.path.join(display_root, entry.name)
            if _entries_seen >= MAX_ENTRIES:
                limit(display_path, "total-entry limit reached")
                break
            _entries_seen += 1
            try:
                info = os.stat(entry.name, dir_fd=directory_fd, follow_symlinks=False)
            except OSError as exc:
                record_scan_error(display_path, None, "inspect entry", exc)
                continue
            if stat.S_ISLNK(info.st_mode):
                record_skipped_entry(display_path, SkippedEntry(errno.ELOOP, "symbolic link not scanned"))
                continue
            if stat.S_ISDIR(info.st_mode):
                if _directories_seen >= MAX_DIRECTORIES:
                    limit(display_path, "directory-count limit reached")
                    break
                if depth >= MAX_TRAVERSAL_DEPTH:
                    limit(display_path, "directory-depth limit reached; subtree not scanned")
                    continue
                _directories_seen += 1
                child_fd = None
                try:
                    child_fd, child_stat = _open_verified(
                        entry.name, dir_fd=directory_fd, allow_directory=True)
                    if not stat.S_ISDIR(child_stat.st_mode):
                        raise NotADirectoryError(errno.ENOTDIR, "entry changed type")
                    _last_directories_scanned += 1
                    accept_entries(display_path, _process_open_file(
                        child_fd, child_stat, display_path, calc_entropy,
                        skew_threshold_days, run_detect))
                    if not stop:
                        child_iterator = os.scandir(child_fd)
                        stack.append((child_fd, child_iterator, display_path, depth + 1))
                        child_fd = None
                except OSError as exc:
                    _record_open_failure(display_path, exc)
                finally:
                    if child_fd is not None:
                        os.close(child_fd)
                continue
            if _files_seen >= MAX_FILES:
                limit(display_path, "file-count limit reached")
                break
            _files_seen += 1
            accept_entries(display_path, _process_file_at(
                entry.name, directory_fd, display_path, calc_entropy,
                skew_threshold_days, run_detect))
    except OSError as exc:
        record_scan_error(target, None, "walk directory", exc)
    finally:
        if root_fd is not None:
            os.close(root_fd)
        for fd, iterator, _, _ in reversed(stack):
            try:
                iterator.close()
            finally:
                os.close(fd)
    return results


def _set_resource_limit():
    global _resource_limit_reached
    _resource_limit_reached = True


def _use_color(stream):
    return bool(getattr(stream, "isatty", lambda: False)()) and "NO_COLOR" not in os.environ


def _banner_grid(text="XTT", gap=1):
    rows = len(_BANNER_GLYPHS["X"])
    grid = [""] * rows
    for index, char in enumerate(text):
        for row in range(rows):
            grid[row] += _BANNER_GLYPHS[char][row] + (
                "0" * gap if index < len(text) - 1 else ""
            )
    return grid

def _render_banner_title(color=True, ascii_only=False):
    grid = _banner_grid()
    height, width = len(grid), len(grid[0])
    lines = []
    for row in range(height + 1):
        line = ""
        for col in range(width + 1):
            filled = row < height and col < width and grid[row][col] == "1"
            shadow = (
                row > 0
                and col > 0
                and row - 1 < height
                and col - 1 < width
                and grid[row - 1][col - 1] == "1"
            )
            if filled:
                fill = "##" if ascii_only else _BANNER_FILL
                line += (WHITE + fill + RESET) if color else fill
            elif shadow:
                shadow_fill = ".." if ascii_only else _BANNER_SHADOW
                line += (GRAY + shadow_fill + RESET) if color else shadow_fill
            else:
                line += _BANNER_EMPTY
        lines.append(line.rstrip())
    return "\n".join(lines)

def build_banner(color=True, ascii_only=False):
    accent, reset = (CYAN, RESET) if color else ("", "")
    return (
        "XTT - Extended Attribute Triage for DFIR  {}v{}{}\n"
        "(c) 2026 Fabio (0xF4B10) (https://github.com/0xf4b10f/XTT)\n\n"
        "{}\n".format(accent, VERSION, reset, _render_banner_title(color, ascii_only))
    )

def print_banner(no_color=False):
    """Print the banner to stderr on a TTY only, keeping stdout clean for piping."""
    if not getattr(sys.stderr, "isatty", lambda: False)():
        return
    encoding = getattr(sys.stderr, "encoding", None) or "utf-8"
    try:
        (_BANNER_FILL + _BANNER_SHADOW).encode(encoding)
        ascii_only = False
    except (LookupError, UnicodeEncodeError):
        ascii_only = True
    print(build_banner(color=not no_color and _use_color(sys.stderr),
                       ascii_only=ascii_only), file=sys.stderr)


def _render_field(value, limit=None):
    """Sanitize a field for display, truncating before the expensive escape."""
    text = str(value)
    if limit is not None and len(text) > limit:
        # Truncate first: escaping expands control characters eightfold, so a
        # multi-megabyte hostile value must never be expanded just to be cut.
        omitted = len(text) - limit
        return "{}[+{} chars truncated for display]".format(
            sanitize_for_terminal(text[:limit]), omitted
        )
    return sanitize_for_terminal(text)


def render_results(
    results, calc_entropy=False, check_skew=False, run_detect=False, no_color=False,
    binary_view="ascii",
):
    """Render sanitized evidence to the terminal."""
    path_width, mtime_width, key_width, entropy_width = 40, 20, 30, 7
    line_length = path_width + key_width + 16
    if check_skew:
        line_length += mtime_width + 3
    if calc_entropy:
        line_length += entropy_width + 3

    header = "\n{:<{}} | ".format("File Path", path_width)
    if check_skew:
        header += "{:<{}} | ".format("Last Modified (file)", mtime_width)
    header += "{:<{}}".format("Key", key_width)
    if calc_entropy:
        header += " | {:<{}}".format("Entropy", entropy_width)
    header += " | Content"
    print(header)
    print("-" * line_length)

    color_enabled = not no_color and _use_color(sys.stdout)
    for entry in results:
        line = "{:<{}} | ".format(
            _render_field(entry["file_path"]), path_width
        )
        if check_skew:
            line += "{:<{}} | ".format(
                _render_field(entry["mtime"]), mtime_width
            )
        line += "{:<{}}".format(
            _render_field(entry["attribute_key"]), key_width
        )
        if calc_entropy:
            line += " | {:<{}}".format(entry["entropy"], entropy_width)
        line += " | "
        continuation = " " * len(line)
        preview = entry.get("_binary_preview") if binary_view == "ascii" else None
        display_content = preview[0] if preview is not None else entry["content"]
        line += _render_field(display_content, MAX_RENDER_CONTENT_CHARS)
        following_lines = []
        if preview is not None:
            following_lines.append(continuation + _render_field(preview[1], MAX_RENDER_CONTENT_CHARS))
        if run_detect and entry.get("detections"):
            label = "T1564.014" if entry.get("is_detected") else "INFO"
            findings = "<<< [{}] {}".format(label, _render_field(entry["detections"]))
            if preview is not None:
                following_lines.append(continuation + findings)
            else:
                line += "  " + findings

        color = ""
        if run_detect and entry.get("is_detected"):
            color = MAGENTA
        elif entry.get("is_high_entropy"):
            color = RED
        elif entry.get("is_skewed"):
            color = YELLOW
        print("{}{}{}".format(color, line, RESET) if color and color_enabled else line)
        for following in following_lines:
            print("{}{}{}".format(color, following, RESET) if color and color_enabled else following)
    print("-" * line_length)


def summarize_results(
    results, files_scanned, calc_entropy=False, check_skew=False, run_detect=False
):
    """Print scan statistics and an explicit incomplete-scan report."""
    files_with_attributes = len({entry["file_path"] for entry in results})
    summary = "Summary: Files examined: {} | Directories examined: {} | Objects w/ EA: {}".format(
        files_scanned, _last_directories_scanned, files_with_attributes
    )
    skipped_count = len(skipped_entries) + _dropped_skipped_entries
    if skipped_count:
        summary += " | Skipped (symlink/non-regular): {}".format(skipped_count)
    if calc_entropy:
        summary += " | High Entropy (>7): {}".format(
            sum(1 for entry in results if entry.get("is_high_entropy"))
        )
    if check_skew:
        skewed_files = len(
            {entry["file_path"] for entry in results if entry.get("is_skewed")}
        )
        summary += (
            " | Files w/ Recent mtime: {} [NOTE: mtime != EA write time]".format(
                skewed_files
            )
        )
    if run_detect:
        detected_attributes = sum(
            1 for entry in results if entry.get("is_detected")
        )
        detected_files = len(
            {entry["file_path"] for entry in results if entry.get("is_detected")}
        )
        summary += " | T1564.014 Detections: {} attr / {} file(s)".format(
            detected_attributes, detected_files
        )
    print(summary)
    print("-" * 80)

    if skipped_count:
        # Not an error, but coverage the analyst must see: these objects were
        # never examined, and on macOS a symlink can itself carry attributes.
        print(
            "[i] {} entr(ies) deliberately not scanned:".format(skipped_count),
            file=sys.stderr,
        )
        for entry in skipped_entries:
            print(
                "    {} | {}".format(
                    sanitize_for_terminal(entry["file_path"]),
                    sanitize_for_terminal(entry["reason"]),
                ),
                file=sys.stderr,
            )
        if _dropped_skipped_entries:
            print(
                "    {} additional skip(s) omitted by reporting limit".format(
                    _dropped_skipped_entries
                ),
                file=sys.stderr,
            )

    error_count = len(scan_errors) + _dropped_scan_errors
    if error_count:
        print(
            "[!] Scan incomplete: {} file/attribute operation(s) failed.".format(
                error_count
            ),
            file=sys.stderr,
        )
        for error in scan_errors:
            fields = (
                error["file_path"],
                error["attribute_key"],
                error["operation"],
                error["error"],
            )
            print(
                "    " + " | ".join(sanitize_for_terminal(field) for field in fields),
                file=sys.stderr,
            )
        if _dropped_scan_errors:
            print(
                "    {} additional error(s) omitted by reporting limit".format(
                    _dropped_scan_errors
                ),
                file=sys.stderr,
            )


def _csv_fieldnames(calc_entropy=False, check_skew=False, run_detect=False):
    fields = ["file_path"]
    if check_skew:
        fields.append("mtime")
    fields.extend(["attribute_key", "content"])
    if calc_entropy:
        fields.append("entropy")
    if run_detect:
        fields.append("detections")
    fields.extend(["entry_type", "value_size", "content_status"])
    return fields


def _identity(info):
    return info.st_dev, info.st_ino


def _check_parent_ancestry(parent_fd, evidence_identity):
    """Check the actual open directory ancestry, independent of path aliases."""
    if evidence_identity is None:
        return
    current = os.dup(parent_fd)
    try:
        for _ in range(4096):
            here = _identity(os.fstat(current))
            if here == evidence_identity:
                raise ValueError("output parent is inside the evidence directory")
            above = os.open("..", _open_flags() | os.O_DIRECTORY, dir_fd=current)
            if _identity(os.fstat(above)) == here:
                os.close(above)
                return
            os.close(current)
            current = above
        raise ValueError("output parent ancestry exceeds verification limit")
    finally:
        os.close(current)


class ReportDestination:
    """Pin a verified report parent for the lifetime of the scan.

    A changed symlink cannot redirect creation. Concurrent directory renames,
    mount changes, and privileged actors remain live-filesystem limitations.
    """
    def __init__(self, output_file, target, is_dir, expected_identity=None):
        self.fd = None
        self.output_file = os.fspath(output_file)
        if os.path.lexists(output_file):
            raise FileExistsError(errno.EEXIST, "output path already exists")
        output = os.path.realpath(output_file)
        evidence = os.path.realpath(target)
        if output == evidence or (is_dir and os.path.commonpath((output, evidence)) == evidence):
            raise ValueError("output path must be outside the evidence directory and differ from the evidence path")
        target_info = os.stat(target, follow_symlinks=False)
        if expected_identity is not None and _identity(target_info) != expected_identity:
            raise OSError(errno.ESTALE, "target identity changed while preparing report")
        if is_dir and not stat.S_ISDIR(target_info.st_mode):
            raise ValueError("evidence directory changed type while preparing report")
        self.evidence_identity = _identity(target_info) if is_dir else None
        self.name = os.path.basename(output)
        if not self.name or len(os.fsencode(self.name + ".manifest.json")) > 255:
            raise ValueError("report filename is empty or too long for its manifest")
        self.names = (self.name, self.name + ".manifest.json")
        parent = os.path.dirname(output)
        # Resolve aliases once, then open every resolved component without following
        # links. This prevents a component swap between realpath and open.
        fd = os.open(os.path.sep, _open_flags() | os.O_DIRECTORY)
        try:
            for component in parent.split(os.path.sep):
                if not component:
                    continue
                child = os.open(component, _open_flags() | os.O_DIRECTORY, dir_fd=fd)
                os.close(fd)
                fd = child
            _check_parent_ancestry(fd, self.evidence_identity)
            for name in self.names:
                try:
                    os.stat(name, dir_fd=fd, follow_symlinks=False)
                except FileNotFoundError:
                    pass
                else:
                    raise FileExistsError(errno.EEXIST, "report or manifest already exists")
            self.fd = fd
        finally:
            if self.fd is None:
                os.close(fd)

    def close(self):
        if self.fd is not None:
            os.close(self.fd)
            self.fd = None


def _scan_incomplete(results):
    return bool(scan_errors or _dropped_scan_errors or _resource_limit_reached
                or any(row.get("content_status") == "not_read" for row in results))


def build_manifest(results, target, is_dir, args, started, finished):
    """Build a self-describing artifact; JSON retains exact strings via escaping."""
    statuses = Counter(row["content_status"] for row in results)
    return {
        "schema_version": 1,
        "tool": "XTT", "version": VERSION,
        "target": os.fsdecode(target),
        "target_kind": "directory" if is_dir else "file",
        "started_utc": started, "finished_utc": finished, "timestamp_timezone": "UTC",
        "platform": sys.platform, "python_version": sys.version.split()[0],
        "options": {"entropy": args.entropy, "time_skew": args.time_skew,
                    "skew_days": args.skew_days if args.time_skew else None,
                    "detect": args.detect, "no_color": args.no_color,
                    "binary_view": args.binary_view},
        "coverage_complete": not _scan_incomplete(results),
        "coverage_scope": "regular files and directories; symlinks and special files excluded",
        "files_examined": _last_files_scanned,
        "directories_examined": _last_directories_scanned,
        "entries_seen": _entries_seen,
        "attribute_rows": len(results),
        "content_status_counts": dict(statuses),
        "all_content_retained": all(row["content_status"] == "complete" for row in results),
        "resource_limit_reached": _resource_limit_reached,
        "limits": {key: value for key, value in globals().items() if key.startswith("MAX_") and isinstance(value, int)},
        "error_count": len(scan_errors) + _dropped_scan_errors,
        "errors": list(scan_errors), "errors_omitted": _dropped_scan_errors,
        "skipped_count": len(skipped_entries) + _dropped_skipped_entries,
        "skipped_entries": list(skipped_entries), "skips_omitted": _dropped_skipped_entries,
        "report_status": "complete",  # Both artifact writes must finish to retain either.
        "cautions": ["Heuristic matches and entropy are not malware verdicts.",
                     "Live evidence may change during a scan; use read-only acquisition and a trusted report parent.",
                     "Decoded/truncated values are not a raw extended-attribute acquisition."],
    }


def export_results(results, destination, manifest, calc_entropy=False,
                   check_skew=False, run_detect=False):
    """Create CSV + JSON exclusively; roll back both on a handled write failure."""
    _check_parent_ancestry(destination.fd, destination.evidence_identity)
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC
    created = []
    pending = []
    completed = False
    digest = hashlib.sha256()

    class HashingWriter:
        def __init__(self, handle):
            self.handle = handle

        def write(self, text):
            written = self.handle.write(text)
            digest.update(text.encode("utf-8"))
            return written

    try:
        # Reserve both names before writing. Never remove a pre-existing artifact.
        for name in destination.names:
            fd = os.open(name, flags, 0o600, dir_fd=destination.fd)
            pending.append(fd)
            created.append((name, _identity(os.fstat(fd))))
        csv_fd, json_fd = pending
        with os.fdopen(csv_fd, "w", newline="", encoding="utf-8") as handle:
            pending.remove(csv_fd)
            fields = _csv_fieldnames(calc_entropy, check_skew, run_detect)
            writer = csv.DictWriter(HashingWriter(handle), fieldnames=fields, extrasaction="ignore")
            writer.writeheader()
            for row in results:
                writer.writerow({field: sanitize_for_csv(row.get(field, "")) for field in fields})
            handle.flush()
            os.fsync(handle.fileno())
        with os.fdopen(json_fd, "w", encoding="utf-8") as handle:
            pending.remove(json_fd)
            artifact_manifest = dict(manifest, csv_file=destination.name,
                                     csv_sha256=digest.hexdigest())
            json.dump(artifact_manifest, handle, ensure_ascii=True, indent=2, allow_nan=False)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        completed = True
    finally:
        for fd in pending:
            os.close(fd)
        if not completed:
            for name, identity in created:
                try:
                    if _identity(os.stat(name, dir_fd=destination.fd, follow_symlinks=False)) == identity:
                        os.unlink(name, dir_fd=destination.fd)
                except OSError:
                    pass
    print("[+] Report exported to: {} (+ .manifest.json)".format(
        sanitize_for_terminal(destination.output_file)))
    return True


def positive_finite_float(value):
    try:
        parsed = float(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("must be a number") from exc
    if not math.isfinite(parsed) or parsed <= 0:
        raise argparse.ArgumentTypeError("must be a positive finite number")
    return parsed


def build_parser(no_color=False):
    parser = argparse.ArgumentParser(
        description="XTT: Extended Attribute Triage Tool.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    # argparse gained its own help colors in Python 3.14. Keep the CLI's
    # explicit color policy effective even when the environment forces color.
    if no_color or "NO_COLOR" in os.environ:
        parser.color = False
    parser.add_argument("--version", action="version", version="XTT {}".format(VERSION))
    target_group = parser.add_mutually_exclusive_group(required=True)
    target_group.add_argument("-d", "--directory", help="Recursive scan of a directory.")
    target_group.add_argument("-f", "--file", help="Scan a single file.")
    parser.add_argument(
        "-e", "--entropy", action="store_true", help="Calculate Shannon entropy per EA."
    )
    parser.add_argument(
        "-t",
        "--time-skew",
        action="store_true",
        help=(
            "Flag files whose mtime is within --skew-days (default: 3). "
            "This is file mtime, not EA write time."
        ),
    )
    parser.add_argument(
        "--skew-days",
        type=positive_finite_float,
        default=3.0,
        metavar="N",
        help="Threshold in days for --time-skew (default: 3).",
    )
    parser.add_argument(
        "--detect",
        action="store_true",
        help="Run static T1564.014 extended-attribute detection rules.",
    )
    parser.add_argument(
        "-w", "--write", metavar="OUTPUT.csv", help="Create a new CSV report."
    )
    parser.add_argument(
        "--no-color", action="store_true",
        help="Disable ANSI colors in the banner and results table.",
    )
    parser.add_argument(
        "--binary-view", choices=("ascii", "hex"), default="ascii",
        help="Terminal view for binary values (default: compact HEX/ASCII lines). CSV retains hex.",
    )
    return parser


def _validate_target(parser, target, is_dir):
    try:
        target_stat = os.stat(target, follow_symlinks=False)
    except OSError as exc:
        parser.error("cannot access target: {}".format(sanitize_for_terminal(exc)))
    if stat.S_ISLNK(target_stat.st_mode):
        parser.error("symbolic-link targets are not accepted")
    if is_dir and not stat.S_ISDIR(target_stat.st_mode):
        parser.error("--directory target is not a directory")
    if not is_dir and stat.S_ISDIR(target_stat.st_mode):
        parser.error("--file target is a directory")


def _validate_output_path(parser, output_file, target, is_dir, expected_identity=None):
    try:
        return ReportDestination(output_file, target, is_dir, expected_identity)
    except (OSError, ValueError) as exc:
        parser.error("cannot prepare report: {}".format(sanitize_for_terminal(exc)))


def _validate_runtime():
    if sys.platform != "darwin" and not sys.platform.startswith("linux"):
        raise RuntimeError("XTT supports macOS and Linux only")
    if sys.version_info < (3, 11):
        raise RuntimeError("XTT 1.4.0 requires Python 3.11 or newer, with security updates")
    minimum = {11: 15, 12: 13, 13: 10, 14: 1}.get(sys.version_info.minor, 0)
    if sys.version_info.micro < minimum:
        raise RuntimeError("update Python to a patched release (plistlib CVE-2025-13837)")
    get_xattr_backend()


def _utc_now():
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def main(argv=None):
    raw_args = sys.argv[1:] if argv is None else list(argv)
    # Parse presentation flags separately so help/version/errors get the same
    # banner policy, including argparse's accepted option abbreviations.
    presentation_parser = argparse.ArgumentParser(add_help=False)
    presentation_parser.color = False
    presentation_parser.add_argument("--no-color", action="store_true")
    presentation, _ = presentation_parser.parse_known_args(raw_args)
    print_banner(no_color=presentation.no_color)
    parser = build_parser(no_color=presentation.no_color)
    args = parser.parse_args(raw_args)
    try:
        _validate_runtime()
    except (RuntimeError, OSError, AttributeError) as exc:
        parser.error(sanitize_for_terminal(exc))
    target = args.directory if args.directory is not None else args.file
    is_dir = args.directory is not None
    _validate_target(parser, target, is_dir)
    try:
        expected_identity = _identity(os.stat(target, follow_symlinks=False))
    except OSError as exc:
        parser.error(sanitize_for_terminal(exc))
    destination = _validate_output_path(
        parser, args.write, target, is_dir, expected_identity) if args.write else None
    try:
        reset_scan_state()
        started = _utc_now()
        skew_days = args.skew_days if args.time_skew else None
        results = collect_results(target, is_dir, args.entropy, skew_days, args.detect,
                                  expected_identity=expected_identity)
        finished = _utc_now()
        # Persist the requested report before terminal output can hit a closed pipe.
        if destination is not None:
            try:
                manifest = build_manifest(results, target, is_dir, args, started, finished)
                export_results(results, destination, manifest, args.entropy,
                               args.time_skew, args.detect)
            except (OSError, ValueError) as exc:
                print("Error: unable to create report bundle: {}".format(
                    sanitize_for_terminal(exc)), file=sys.stderr)
                return 2
        render_results(results, args.entropy, args.time_skew, args.detect, args.no_color,
                       args.binary_view)
        summarize_results(results, _last_files_scanned, args.entropy,
                          args.time_skew, args.detect)
        if any(row.get("content_status") == "not_read" for row in results):
            print("[!] Scan incomplete: attribute content exceeded the read limit.", file=sys.stderr)
        return 2 if _scan_incomplete(results) else 0
    finally:
        if destination is not None:
            destination.close()


if __name__ == "__main__":
    try:
        sys.exit(main())
    except BrokenPipeError:
        try:
            sys.stdout.close()
        finally:
            sys.exit(1)
