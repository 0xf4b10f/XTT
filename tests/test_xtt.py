"""Security and behavior regressions. Run: python3 -m unittest discover -s tests -v."""

import contextlib
import csv
import ctypes
import errno
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import plistlib
import stat
import struct
import subprocess
import sys
import tempfile
import unittest
from unittest import mock


ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("xtt", ROOT / "xtt.py")
xtt = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(xtt)


class Fixture(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="xtt-test-")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.evidence = self.root / "evidence"
        self.evidence.mkdir()
        self.file = self.evidence / "file"
        self.file.write_bytes(b"fixture")
        xtt.reset_scan_state()

    def main(self, *args):
        self.out, self.err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(self.out), contextlib.redirect_stderr(self.err):
            return xtt.main(list(args))

    def set_ea(self, path, value, name=None):
        backend = xtt.get_xattr_backend()
        setter = backend.libc.setxattr
        if sys.platform == "darwin":
            name = name or "com.xtt.test"
            setter.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_void_p,
                               ctypes.c_size_t, ctypes.c_uint32, ctypes.c_int]
            args = (os.fsencode(path), name.encode(), value, len(value), 0, 0)
        else:
            name = name or "user.xtt.test"
            setter.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_void_p,
                               ctypes.c_size_t, ctypes.c_int]
            args = (os.fsencode(path), name.encode(), value, len(value), 0)
        setter.restype = ctypes.c_int
        ctypes.set_errno(0)
        if setter(*args) != 0:
            code = ctypes.get_errno()
            if code in (errno.ENOTSUP, errno.EOPNOTSUPP):
                self.skipTest("fixture filesystem does not support extended attributes")
            raise OSError(code, os.strerror(code))
        return name


class DecoderTests(unittest.TestCase):
    def test_binary_preview_shows_readable_runs_without_dot_flood(self):
        raw = b"MZ" + b"\x00" * 64 + b"PE\x00\x00Hello world\xff"
        preview = xtt.binary_ascii_preview(raw)
        self.assertEqual(preview[1], "ASCII: MZ | PE | Hello world")
        self.assertNotIn("....", preview[1])
        self.assertNotIn("\x00", "".join(preview))

    def test_binary_preview_has_no_control_characters(self):
        preview = xtt.binary_ascii_preview(b'\xff\x1b[31mhello\nworld\x00"\\test')
        for field in preview:
            self.assertTrue(field.isascii())
            self.assertTrue(field.isprintable())
            self.assertNotIn("\x1b", field)

    def test_binary_preview_limits_scan_and_display(self):
        raw = b"MZ\x00" + b"A" * 400 + b"\xffTAIL_OUTSIDE_WINDOW"
        preview = xtt.binary_ascii_preview(raw)
        self.assertTrue(all(field.endswith("...") for field in preview))
        self.assertEqual(len(preview[0][5:-3]), 50)
        self.assertEqual(len(preview[1][7:-3]), 50)
        self.assertEqual(preview[0][5:-3], raw.hex()[:50])
        self.assertNotIn("TAIL_OUTSIDE_WINDOW", "".join(preview))
        for size in (24, 25, 26, 49, 50, 51):
            with self.subTest(size=size):
                hex_line, ascii_line = xtt.binary_ascii_preview(b"A" * size)
                self.assertEqual(hex_line.endswith("..."), size * 2 > 50)
                self.assertEqual(ascii_line.endswith("..."), size > 50)

    def test_binary_preview_without_readable_ascii(self):
        self.assertEqual(xtt.binary_ascii_preview(b"\xff\x00\x01")[1], "ASCII: <none>")
        self.assertEqual(xtt.binary_ascii_preview(b""), ("HEX: <none>", "ASCII: <none>"))

    def test_literal_hex_text_is_not_classified_as_binary(self):
        result, status, content_format = xtt.decode_ea_content(
            "key", b"HEX:4d5a plain text", return_format=True)
        self.assertEqual(result, "HEX:4d5a plain text")
        self.assertEqual(status, "complete")
        self.assertEqual(content_format, "text")

    def test_nul_bearing_utf8_uses_binary_view(self):
        raw = b"MZ\x00\x00readable message\x00"
        content, status, content_format = xtt.decode_ea_content("key", raw, return_format=True)
        self.assertEqual(content, "HEX:" + raw.hex())
        self.assertEqual(content_format, "hex")
        self.assertEqual(status, "complete")

    def test_quarantine_rejects_signed_or_nonhex_fields_without_approval(self):
        for flags, timestamp in (("-1", "6553f100"), ("+1", "6553f100"),
                                 ("", "6553f100"), ("xyz", "6553f100"),
                                 ("0040", "-1"), ("0040", "+1")):
            raw = (flags + ";" + timestamp + ";Safari;id").encode()
            with self.subTest(raw=raw):
                result = xtt.parse_quarantine(raw)
                self.assertIn("QUARANTINE INVALID", result)
                self.assertIn("HEX:" + raw.hex(), result)
                self.assertNotIn("USER_APPROVED", result)

    def test_quarantine_numeric_limit_preserves_original_value(self):
        raw = b"1" * 33 + b";6553f100;Safari;retained-identifier"
        result, status = xtt.decode_ea_content("com.apple.quarantine", raw, True)
        self.assertIn("QUARANTINE INVALID", result)
        self.assertIn("HEX:" + raw.hex(), result)
        self.assertEqual(status, "complete")

    def test_quarantine_rejected_value_obeys_content_budget(self):
        raw = b"1" * 33 + b";6553f100;Safari;id"
        with mock.patch.object(xtt, "MAX_CONTENT_CHARS", 50):
            result, status = xtt.decode_ea_content("com.apple.quarantine", raw, True)
        self.assertEqual(status, "content_truncated")
        self.assertIn("characters omitted", result)

    def test_quarantine_uses_unix_epoch_and_utc(self):
        result = xtt.parse_quarantine(b"0083;6553f100;Safari;id")
        self.assertIn("2023-11-14T22:13:20Z", result)
        self.assertIn("DOWNLOAD|SANDBOXED", result)
        self.assertNotIn("USER_APPROVED", result)

    def test_approval_bit(self):
        self.assertIn("USER_APPROVED", xtt.parse_quarantine(b"0040;6553f100;Safari;id"))

    def test_hostile_quarantine_numbers(self):
        self.assertIn("INVALID", xtt.parse_quarantine(b"1" * 100 + b";0"))
        self.assertIn("RAW", xtt.parse_quarantine(b"\xff"))

    def test_plist_leaf_truncation_is_machine_readable(self):
        raw = plistlib.dumps({"url": "A" * 1000}, fmt=plistlib.FMT_BINARY)
        result, status = xtt.decode_ea_content("key", raw, return_status=True)
        self.assertEqual(status, "plist_truncated")
        self.assertTrue(result.startswith("[BPLIST TRUNCATED]"))

    def test_plist_depth_and_shared_references_are_bounded(self):
        node = ["leaf"]
        for _ in range(40):
            node = [node, node]
        raw = plistlib.dumps(node, fmt=plistlib.FMT_BINARY)
        result, status = xtt.decode_ea_content("key", raw, return_status=True)
        self.assertEqual(status, "plist_truncated")
        self.assertLess(len(result), xtt.MAX_PLIST_RENDER_CHARS + 100)

    def test_malformed_plist_trailer_falls_back(self):
        raw = b"bplist00" + b"\x00\x08" + struct.pack(
            ">6xBBQQQ", 1, 1, 2**63, 0, 9)
        result = xtt.decode_ea_content("key", raw)
        self.assertTrue(result.startswith("HEX:"))

    def test_ordinary_plist(self):
        result, status = xtt.decode_ea_content(
            "key", plistlib.dumps({"a": 1}, fmt=plistlib.FMT_BINARY), True)
        self.assertEqual(status, "complete")
        self.assertIn("'a': 1", result)

    def test_content_cannot_forge_truncation_status(self):
        _, status = xtt.decode_ea_content("key", b"[BPLIST TRUNCATED] forged", True)
        self.assertEqual(status, "complete")

    def test_text_bound(self):
        with mock.patch.object(xtt, "MAX_CONTENT_CHARS", 4):
            result, status = xtt.decode_ea_content("key", b"abcdefgh", True)
        self.assertEqual(status, "content_truncated")
        self.assertIn("4 characters omitted", result)

    def test_terminal_and_csv_sanitization(self):
        hostile = "\x1b[31m\n\u2028\udcff"
        for sanitizer in (xtt.sanitize_for_terminal, xtt.sanitize_for_csv):
            text = sanitizer(hostile)
            self.assertTrue(text.isprintable())
            self.assertIn("[U+2028]", text)
            self.assertIn("[U+DCFF]", text)
        for prefix in ("=", "+", "-", "@", "  ="):
            self.assertTrue(xtt.sanitize_for_csv(prefix + "1").startswith("'"))

    def test_namespace_is_informational_on_linux_only(self):
        with mock.patch.object(xtt.sys, "platform", "linux"):
            for key in ("security.selinux", "security.capability"):
                findings = xtt.detect_findings(key, b"normal")
                self.assertTrue(findings)
                self.assertTrue(all(item.startswith("NS-INFO:") for item in findings))
        with mock.patch.object(xtt.sys, "platform", "darwin"):
            self.assertEqual(xtt.detect_findings("security.selinux", b"normal"), [])

    def test_executable_magic(self):
        self.assertTrue(any(item.startswith("EXEC-MAGIC:") for item in
                            xtt.detect_findings("ordinary", b"\x7fELFfixture")))


class PresentationTests(Fixture):
    class TtyBuffer(io.StringIO):
        def isatty(self):
            return True

    def tty_main(self, *args):
        out, err = self.TtyBuffer(), self.TtyBuffer()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = xtt.main(list(args))
        return code, out.getvalue(), err.getvalue()

    def test_static_banner_has_current_version_and_branding(self):
        banner = xtt.build_banner(color=False)
        self.assertIn("v1.4.0", banner)
        self.assertIn("Fabio", banner)
        self.assertIn("https://github.com/0xf4b10f/XTT", banner)
        self.assertNotIn("\x1b", banner)

    def test_banner_uses_stderr_only_on_tty(self):
        out, err = io.StringIO(), self.TtyBuffer()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            xtt.print_banner(no_color=True)
        self.assertEqual(out.getvalue(), "")
        self.assertIn("Extended Attribute Triage for DFIR", err.getvalue())

    def test_banner_is_absent_when_stderr_is_redirected(self):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            xtt.print_banner()
        self.assertEqual(out.getvalue(), "")
        self.assertEqual(err.getvalue(), "")

    def test_no_color_disables_banner_and_result_colors(self):
        self.set_ea(self.file, b"\x7fELFfixture")
        with mock.patch.dict(os.environ):
            os.environ.pop("NO_COLOR", None)
            code, out, err = self.tty_main("-f", str(self.file), "--detect")
            self.assertEqual(code, 0)
            self.assertIn("\x1b[35m", out)
            self.assertIn("\x1b", err)
            code, out, err = self.tty_main("-f", str(self.file), "--detect", "--no-color")
            self.assertEqual(code, 0)
            self.assertNotIn("\x1b", out + err)
            self.assertNotIn("NO_COLOR", os.environ)

    def test_no_color_environment_disables_both_streams(self):
        self.set_ea(self.file, b"\x7fELFfixture")
        with mock.patch.dict(os.environ, {"NO_COLOR": ""}):
            code, out, err = self.tty_main("-f", str(self.file), "--detect")
        self.assertEqual(code, 0)
        self.assertNotIn("\x1b", out + err)

    def test_ascii_terminal_gets_ascii_banner(self):
        class AsciiBuffer(self.TtyBuffer):
            @property
            def encoding(self):
                return "ascii"
        err = AsciiBuffer()
        with contextlib.redirect_stderr(err):
            xtt.print_banner(no_color=True)
        self.assertTrue(err.getvalue().isascii())
        self.assertIn("##", err.getvalue())

    def test_help_and_version_banner_respect_no_color(self):
        for flag in ("--help", "--version"):
            out, err = self.TtyBuffer(), self.TtyBuffer()
            with self.subTest(flag=flag), mock.patch.dict(os.environ, {"FORCE_COLOR": "1"}), contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                with self.assertRaises(SystemExit) as raised:
                    xtt.main(["--no-col", flag])
                self.assertEqual(raised.exception.code, 0)
                self.assertIn("v1.4.0", err.getvalue())
                self.assertNotIn("\x1b", out.getvalue() + err.getvalue())

    def test_redirected_stdout_stays_clean_with_tty_stderr(self):
        self.set_ea(self.file, b"\x7fELFfixture")
        out, err = io.StringIO(), self.TtyBuffer()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            self.assertEqual(xtt.main(["-f", str(self.file), "--detect"]), 0)
        self.assertNotIn("Extended Attribute Triage for DFIR", out.getvalue())
        self.assertNotIn("\x1b", out.getvalue())
        self.assertIn("Extended Attribute Triage for DFIR", err.getvalue())

    def test_ai_scan_flag_is_not_available(self):
        with self.assertRaises(SystemExit) as raised:
            self.main("-f", str(self.file), "--detect-prompt-injection")
        self.assertEqual(raised.exception.code, 2)


class ScanTests(Fixture):
    def test_native_file_root_and_nested_directory_attributes(self):
        sub = self.evidence / "sub"
        sub.mkdir()
        for path, value in ((self.evidence, b"root"), (sub, b"child"), (self.file, b"file")):
            self.set_ea(path, value)
        rows = xtt.collect_results(str(self.evidence), True)
        values = {row["content"] for row in rows}
        self.assertTrue({"root", "child", "file"}.issubset(values))
        self.assertEqual(xtt._last_files_scanned, 1)
        self.assertEqual(xtt._last_directories_scanned, 2)

    def test_symlinks_and_fifo_are_reported(self):
        sub = self.evidence / "sub"
        sub.mkdir()
        (self.evidence / "file-link").symlink_to(self.file)
        (self.evidence / "dir-link").symlink_to(sub)
        os.mkfifo(self.evidence / "pipe")
        xtt.collect_results(str(self.evidence), True)
        self.assertEqual(len(xtt.skipped_entries), 3)
        self.assertFalse(xtt.scan_errors)

    def test_verified_open_detects_identity_change(self):
        real_fstat = xtt.os.fstat
        def changed(fd):
            info = real_fstat(fd)
            fields = list(info)
            fields[1] = info.st_ino + 1
            return os.stat_result(fields)
        with mock.patch.object(xtt.os, "fstat", side_effect=changed):
            with self.assertRaises(OSError):
                xtt._open_verified(self.file)

    def test_target_identity_change_is_reported(self):
        xtt.collect_results(str(self.evidence), True, expected_identity=(-1, -1))
        self.assertTrue(xtt.scan_errors)
        self.assertEqual(xtt._last_directories_scanned, 0)

    def test_directory_entry_and_depth_limits(self):
        sub = self.evidence / "sub"
        sub.mkdir()
        for limit_name, limit_value in (("MAX_DIRECTORIES", 1), ("MAX_ENTRIES", 1),
                                         ("MAX_TRAVERSAL_DEPTH", 0)):
            with self.subTest(limit=limit_name):
                xtt.reset_scan_state()
                with mock.patch.object(xtt, limit_name, limit_value):
                    xtt.collect_results(str(self.evidence), True)
                self.assertTrue(xtt._resource_limit_reached)
                self.assertTrue(xtt.scan_errors)

    def test_file_limit(self):
        (self.evidence / "second").write_text("fixture")
        with mock.patch.object(xtt, "MAX_FILES", 1):
            xtt.collect_results(str(self.evidence), True)
        self.assertTrue(xtt._resource_limit_reached)
        self.assertEqual(xtt._last_files_scanned, 1)

    def test_global_budget_retains_partial_results(self):
        self.set_ea(self.file, b"a", "com.xtt.a" if sys.platform == "darwin" else "user.xtt.a")
        self.set_ea(self.file, b"b", "com.xtt.b" if sys.platform == "darwin" else "user.xtt.b")
        with mock.patch.object(xtt, "MAX_RESULTS", 1):
            rows = xtt.collect_results(str(self.file), False)
        self.assertEqual(len(rows), 1)
        self.assertTrue(xtt._resource_limit_reached)

    def test_attribute_read_error_is_reported(self):
        backend = mock.Mock()
        backend.list_names.return_value = [b"key"]
        backend.read_value.side_effect = PermissionError(errno.EACCES, "denied")
        with mock.patch.object(xtt, "get_xattr_backend", return_value=backend):
            self.assertEqual(xtt.process_file(self.file), [])
        self.assertEqual(xtt.scan_errors[0]["operation"], "read attribute")

    def test_unread_value_marks_coverage_incomplete(self):
        backend = mock.Mock()
        backend.list_names.return_value = [b"key"]
        backend.read_value.return_value = (None, xtt.MAX_EA_DETECT_SIZE + 1, False)
        with mock.patch.object(xtt, "get_xattr_backend", return_value=backend):
            rows = xtt.process_file(self.file)
        self.assertEqual(rows[0]["content_status"], "not_read")
        self.assertTrue(xtt._scan_incomplete(rows))

    def test_transient_value_runs_magic_detection(self):
        backend = mock.Mock()
        backend.list_names.return_value = [b"ordinary"]
        backend.read_value.return_value = (b"\x7fELFfixture", xtt.MAX_EA_SIZE + 1, False)
        with mock.patch.object(xtt, "get_xattr_backend", return_value=backend):
            rows = xtt.process_file(self.file, run_detect=True)
        self.assertEqual(rows[0]["content_status"], "not_stored")
        self.assertTrue(rows[0]["is_detected"])

    def test_erange_retry_in_backend(self):
        backend = xtt.LibcXattrBackend()
        with mock.patch.object(backend, "_get_call", side_effect=[
            4, OSError(errno.ERANGE, "changed"), 0,
        ]):
            self.assertEqual(backend.read_value(0, b"key"), (b"", 0, True))

    def test_name_list_limit_before_allocation(self):
        backend = xtt.LibcXattrBackend()
        with mock.patch.object(backend, "_list_call", return_value=xtt.MAX_XATTR_LIST_SIZE + 1):
            with self.assertRaises(xtt.XattrLimitError):
                backend.list_names(0)


class ReportTests(Fixture):
    def test_binary_ascii_screen_preview_preserves_hex_csv(self):
        raw = b"MZ" + b"\x00" * 64 + b"PE\x00\x00Hello world\xff"
        key = self.set_ea(self.file, raw)
        report = self.root / "binary.csv"
        self.assertEqual(self.main("-f", str(self.file), "--no-color", "-w", str(report)), 0)
        lines = self.out.getvalue().splitlines()
        index = next(index for index, line in enumerate(lines) if " | HEX: " in line and key in line)
        self.assertTrue(lines[index].endswith(raw.hex()[:50] + "..."))
        self.assertEqual(lines[index + 1].lstrip(), "ASCII: MZ | PE | Hello world")
        self.assertNotIn("HEX:" + raw.hex(), self.out.getvalue())
        with report.open(newline="") as handle:
            row = next(row for row in csv.DictReader(handle) if row["attribute_key"] == key)
        self.assertEqual(row["content"], "HEX:" + raw.hex())
        self.assertNotIn("_binary_preview", row)
        manifest = json.loads(Path(str(report) + ".manifest.json").read_text())
        self.assertEqual(manifest["options"]["binary_view"], "ascii")

    def test_hex_terminal_view_remains_available(self):
        raw = b"MZ\x00\xfffixture"
        self.set_ea(self.file, raw)
        self.assertEqual(self.main("-f", str(self.file), "--binary-view", "hex", "--no-color"), 0)
        self.assertIn("HEX:" + raw.hex(), self.out.getvalue())
        self.assertNotIn("ASCII:", self.out.getvalue())

    def test_rejected_quarantine_bytes_survive_csv_and_manifest(self):
        raw = b"1" * 33 + b";6553f100;Safari;retained-identifier"
        backend = mock.Mock()
        backend.list_names.return_value = [b"com.apple.quarantine"]
        backend.read_value.return_value = (raw, len(raw), True)
        report = self.root / "quarantine.csv"
        with mock.patch.object(xtt, "get_xattr_backend", return_value=backend):
            self.assertEqual(self.main("-f", str(self.file), "--no-color", "-w", str(report)), 0)
        with report.open(newline="") as handle:
            row = next(csv.DictReader(handle))
        self.assertIn("HEX:" + raw.hex(), row["content"])
        self.assertEqual(row["content_status"], "complete")
        manifest = json.loads(Path(str(report) + ".manifest.json").read_text())
        self.assertTrue(manifest["all_content_retained"])
        self.assertTrue(manifest["options"]["no_color"])
        self.assertNotIn("\x1b", report.read_text())

    def destination(self, output=None):
        destination = xtt.ReportDestination(output or self.root / "report.csv",
                                            self.evidence, True)
        self.addCleanup(destination.close)
        return destination

    def test_empty_report_is_created_with_manifest(self):
        report = self.root / "report.csv"
        self.assertEqual(self.main("-d", str(self.evidence), "-w", str(report)), 0)
        self.assertTrue(report.exists())
        manifest = json.loads(Path(str(report) + ".manifest.json").read_text())
        self.assertTrue(manifest["coverage_complete"])
        self.assertEqual(manifest["attribute_rows"], 0)
        self.assertEqual(manifest["directories_examined"], 1)
        self.assertEqual(manifest["files_examined"], 1)
        self.assertEqual(manifest["csv_sha256"], hashlib.sha256(report.read_bytes()).hexdigest())
        self.assertEqual(stat.S_IMODE(report.stat().st_mode), 0o600)
        with report.open(newline="") as stream:
            self.assertEqual(list(csv.DictReader(stream)), [])

    def test_csv_and_manifest_preserve_hostile_filename(self):
        hostile = self.evidence / "=formula\x1b\u2028"
        hostile.write_text("fixture")
        self.set_ea(hostile, b"=1+1\x1b[31m\n")
        report = self.root / "report.csv"
        self.assertEqual(self.main("-d", str(self.evidence), "-w", str(report)), 0)
        with report.open(newline="") as stream:
            rows = list(csv.DictReader(stream))
        row = next(row for row in rows if "formula" in row["file_path"])
        self.assertIn("[U+2028]", row["file_path"])
        self.assertTrue(row["content"].startswith("'=1+1"))

    def test_manifest_preserves_errors_and_skips(self):
        (self.evidence / "link").symlink_to(self.file)
        backend = mock.Mock()
        backend.list_names.side_effect = PermissionError(errno.EACCES, "denied")
        report = self.root / "report.csv"
        with mock.patch.object(xtt, "get_xattr_backend", return_value=backend):
            self.assertEqual(self.main("-d", str(self.evidence), "-w", str(report)), 2)
        manifest = json.loads(Path(str(report) + ".manifest.json").read_text())
        self.assertFalse(manifest["coverage_complete"])
        self.assertEqual(manifest["skipped_count"], 1)
        self.assertGreater(manifest["error_count"], 0)

    def test_existing_csv_manifest_and_dangling_symlink_refused(self):
        report = self.root / "report.csv"
        for occupied in (report, Path(str(report) + ".manifest.json")):
            occupied.write_text("keep")
            with self.assertRaises(FileExistsError):
                self.destination(report)
            self.assertEqual(occupied.read_text(), "keep")
            occupied.unlink()
        report.symlink_to(self.root / "missing")
        with self.assertRaises(FileExistsError):
            self.destination(report)

    def test_static_parent_alias_into_evidence_refused(self):
        alias = self.root / "alias"
        alias.symlink_to(self.evidence)
        with self.assertRaises(ValueError):
            self.destination(alias / "report.csv")

    def test_report_preparation_rejects_changed_evidence_identity(self):
        with self.assertRaises(OSError):
            xtt.ReportDestination(self.root / "report.csv", self.evidence, True,
                                  expected_identity=(-1, -1))

    def test_parent_symlink_swap_cannot_redirect_export(self):
        safe = self.root / "safe"
        safe.mkdir()
        alias = self.root / "alias"
        alias.symlink_to(safe)
        destination = self.destination(alias / "report.csv")
        alias.unlink()
        alias.symlink_to(self.evidence)
        with contextlib.redirect_stdout(io.StringIO()):
            xtt.export_results([], destination, {"report_status": "complete"})
        self.assertTrue((safe / "report.csv").exists())
        self.assertFalse((self.evidence / "report.csv").exists())

    def test_parent_renamed_into_evidence_before_export_is_refused(self):
        safe = self.root / "safe"
        safe.mkdir()
        destination = self.destination(safe / "report.csv")
        safe.rename(self.evidence / "moved")
        with self.assertRaises(ValueError):
            xtt.export_results([], destination, {})
        self.assertFalse((self.evidence / "moved" / "report.csv").exists())

    def test_manifest_write_failure_rolls_back_both(self):
        destination = self.destination()
        with mock.patch.object(xtt.json, "dump", side_effect=OSError("disk full")):
            with self.assertRaises(OSError):
                xtt.export_results([], destination, {})
        for name in destination.names:
            self.assertFalse((self.root / name).exists())

    def test_csv_write_failure_rolls_back_both(self):
        destination = self.destination()
        with mock.patch.object(xtt.csv.DictWriter, "writeheader", side_effect=OSError("disk full")):
            with self.assertRaises(OSError):
                xtt.export_results([], destination, {})
        for name in destination.names:
            self.assertFalse((self.root / name).exists())

    def test_managed_descriptor_is_closed_after_main(self):
        destinations = []
        original = xtt.ReportDestination
        def capture(*args):
            destination = original(*args)
            destinations.append(destination)
            return destination
        with mock.patch.object(xtt, "ReportDestination", side_effect=capture):
            self.assertEqual(self.main("-d", str(self.evidence), "-w",
                                       str(self.root / "report.csv")), 0)
        self.assertIsNone(destinations[0].fd)

    def test_conflict_after_preflight_preserves_existing_manifest(self):
        destination = self.destination()
        manifest = self.root / destination.names[1]
        manifest.write_text("keep")
        with self.assertRaises(FileExistsError):
            xtt.export_results([], destination, {})
        self.assertEqual(manifest.read_text(), "keep")
        self.assertFalse((self.root / destination.names[0]).exists())

    def test_surrogate_fields_do_not_abort_export(self):
        destination = self.destination()
        row = {"file_path": "bad\udcff", "attribute_key": "key\udcff", "content": "value\udcff"}
        with contextlib.redirect_stdout(io.StringIO()):
            xtt.export_results([row], destination, {"target": "bad\udcff"})
        self.assertIn("[U+DCFF]", (self.root / destination.name).read_text())
        parsed = json.loads((self.root / destination.names[1]).read_text())
        self.assertEqual(parsed["target"], "bad\udcff")

    def test_rejected_invocation(self):
        for args in (("-d", str(self.file)), ("-f", str(self.evidence)),
                     ("-f", str(self.file), "--skew-days", "nan")):
            with self.subTest(args=args), self.assertRaises(SystemExit) as raised:
                self.main(*args)
            self.assertEqual(raised.exception.code, 2)

    def test_cli_version(self):
        result = subprocess.run([sys.executable, str(ROOT / "xtt.py"), "--version"],
                                capture_output=True, text=True, timeout=10)
        self.assertEqual(result.returncode, 0)
        self.assertEqual(result.stdout.strip(), "XTT 1.4.0")


if __name__ == "__main__":
    unittest.main()
