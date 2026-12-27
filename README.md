# XTT 1.4.0

Extended Attributes Triage Tool for macOS and Linux. XTT inventories and decodes extended attributes (EAs) on regular files and directories, with optional entropy analysis, recent-file-mtime highlighting, and static triage rules for MITRE ATT&CK [T1564.014](https://attack.mitre.org/techniques/T1564/014/).

Single Python file. No third-party runtime or test dependencies.

## Requirements

- macOS or Linux, with a filesystem supporting extended attributes.
- A maintained, security-patched CPython 3.11 or newer. Minimum accepted patch versions are **3.11.15, 3.12.13, 3.13.10, and 3.14.1**; stable 3.15+ is accepted. Install the latest security release for your branch, not merely these minimums.
- Permission to read the evidence. Do not run with elevated privileges unless the investigation requires it. Attributes hidden by the operating system's access policy may not appear in the inventory.

The patch minimums address [CVE-2025-13837 in plistlib](https://www.cve.org/CVERecord?id=2025-13837). XTT additionally validates binary-plist trailer fields before parsing. These controls do not replace current Python security updates.

## Installation

From a checkout containing this release at its root:

```sh
git clone https://github.com/0xf4b10f/XTT.git
cd XTT
python3 xtt.py --version
```

From this local versioned workspace, use `python3 v1.4.0/xtt.py --version`. The contents of `v1.4.0/` are designed to become the GitHub repository root; see [RELEASE.md](RELEASE.md).

## Usage

```sh
python3 xtt.py -f suspicious_file
python3 xtt.py -d /evidence
python3 xtt.py -d /evidence -e -t --skew-days 1 --detect
python3 xtt.py -d /evidence --detect -w /cases/findings.csv
```

| Option | Meaning |
| --- | --- |
| `-f`, `--file FILE` | Scan one regular file |
| `-d`, `--directory DIR` | Scan the root directory, nested directories, and regular files |
| `-e`, `--entropy` | Shannon entropy on raw EA bytes |
| `-t`, `--time-skew` | Highlight files or directories with recent or future mtime |
| `--skew-days N` | Positive finite mtime age threshold in days, default `3` |
| `--detect` | Enable static EA triage rules |
| `-w`, `--write FILE.csv` | Create a new CSV and `FILE.csv.manifest.json` |
| `--no-color` | Disable ANSI colors in the banner and results table |
| `--binary-view ascii\|hex` | Compact HEX/ASCII lines by default; choose `hex` for detailed byte output |
| `--version` | Print version and exit |

All existing v1.3.0 CLI flags remain available. The Python helper functions are internal, not a stable library API. **Python 3.6 through 3.10 are no longer supported.**

### Banner and color

An XTT banner identifies the current version and author on terminal stderr, including for help and version commands. It is omitted when stderr is redirected and never enters stdout, CSV, or JSON. Terminals that cannot encode the block glyphs receive an ASCII banner.

`--no-color` disables colors in both the banner and results table. The `NO_COLOR` environment variable does the same when present, including when empty. These settings retain plain text output and do not change detection or decoding. No AI prompt-injection scanning functionality is included.

```sh
python3 xtt.py --no-color -d /evidence --detect
```

### Compact binary content

Binary fallback values appear on two aligned screen lines: the first 50 hexadecimal characters, then the first 50 characters of the readable ASCII preview. Each line ends in `...` only when its displayed character limit omits characters; complete short values and `<none>` have no ellipsis. For example:

```text
HEX: 4d5a000000000000000000000000000000000000000000000000...
ASCII: MZ | This is a harmless XTT test PE. | PE
```

The ASCII preview examines at most the first 256 bytes, omits binary gaps and unreadable bytes, and retains at most 50 readable-run characters. It is a lossy readability aid, not a full strings extraction or a claim that all embedded text was shown. `<none>` means no qualifying ASCII run was found in that prefix and has no trailing ellipsis. ASCII ellipses concern readable runs found within the bounded prefix; their absence does not imply that bytes beyond the 256-byte scan window were examined. Detection details, when enabled, follow on a separate line. Ordinary UTF-8 text and structured decoders keep their existing display.

The CSV retains the bounded hexadecimal value, not the preview. NUL-bearing generic values are treated as binary even if their other bytes happen to be valid UTF-8. Select the detailed terminal view when needed:

```sh
python3 xtt.py -f suspicious_file --detect --binary-view hex
```

## Reports and completeness

`-w /cases/findings.csv` creates two files, each with mode `0600` subject to a more restrictive umask:

- `findings.csv`: sanitized rows, including a header when no attributes were found.
- `findings.csv.manifest.json`: tool and schema versions, target, options, UTC scan times, platform and Python version, file/directory counts, errors, policy skips, resource limits, content-status counts, and the CSV's SHA-256 digest.

Keep both together. `report_status: "complete"` means the bundle was written successfully; **`coverage_complete` is the separate scan-completeness indicator**. The manifest declares its coverage scope as regular files and directories. Symlinks and special files remain outside that scope and are listed as skips. A successful scoped scan does not imply that symlinks or inaccessible namespaces were examined.

`coverage_complete` is false when a scan operation fails, a collection/traversal budget is hit, or attribute content exceeds the read limit. `all_content_retained` separately indicates whether any row was truncated or discarded under value-level budgets. Neither field establishes that live evidence remained unchanged during the scan.

CSV columns preserve the previous optional columns and append `entry_type`, `value_size`, and `content_status`. Status values are:

| Status | Meaning |
| --- | --- |
| `complete` | Decoded or literal value retained under current budgets |
| `plist_truncated` | Binary plist rendering hit a depth, node, character, or leaf limit |
| `content_truncated` | Decoded text exceeded the overall content limit |
| `not_stored` | Oversized value read transiently; content rules run if enabled, entropy sampled if enabled |
| `not_read` | Value exceeded the read limit; content rules could not run; exit `2` |

Malformed or oversized binary plists fall back to literal UTF-8 or hex when possible. This is an inventory and triage report, not a raw-byte acquisition format. Terminal content is shortened to 4,096 source characters per row; the CSV uses the bounded decoded value. Control-character escaping can expand the displayed/exported text. Status comes from trusted processing state, not matching marker text inside evidence.

The CSV neutralizes formula-like values with a leading apostrophe and escapes non-printable characters. The JSON uses ASCII escapes so it retains path/error strings, including surrogate escapes, without embedding literal terminal controls. A SHA-256 digest binds the manifest to the CSV; it does not authenticate either artifact against a party able to replace both.

Report creation refuses an existing CSV or manifest. Both names are reserved exclusively. Handled write failures remove the artifacts created by that attempt. A crash or power loss can still leave partial files; a missing or invalid manifest, or a digest mismatch, invalidates the report bundle.

## Evidence and filesystem safety

Evidence is opened read-only using verified file descriptors, `O_NOFOLLOW`, `O_CLOEXEC`, and `O_NONBLOCK`. Traversal streams through directory descriptors and verifies file identity across stat/open. Symlinks and non-regular entries are disclosed rather than opened intentionally. Output uses a parent directory descriptor pinned before collection, so changing a parent symlink cannot redirect report creation.

The report parent must be outside a directory being scanned. Its actual descriptor ancestry is checked before collection and again before export. Use a **trusted report directory and read-only evidence or a snapshot**. Concurrent directory renames after a check, mount changes, mutable ancestor paths, and privileged actors remain limitations of a live filesystem. Read-only file opens alone do not guarantee forensic immutability, prevent all filesystem side effects, or produce an atomic snapshot of changing attributes.

When scanning one file, a sibling report is permitted. When scanning `/`, there is no ordinary local report directory outside that tree; capture stdout/stderr externally or scan an appropriately scoped evidence mount instead.

## Decoding and interpretation

### Quarantine

`com.apple.quarantine` uses `flags;hex-Unix-seconds;agent;UUID`. The timestamp is decoded directly as Unix seconds, then displayed in UTC. The quarantine events database uses a different epoch; its offset must not be added to this EA. [Timestamp reference](https://www.macforensics.app/en/artifacts/quarantine-events).

```text
[QUARANTINE] flags=DOWNLOAD|SANDBOXED (0083) | ts=2023-11-14T22:13:20Z | agent=Safari | uuid=id
```

Flags decoded from [Apple's WebKit definitions](https://github.com/apple-oss-distributions/WebKit/blob/main/Source/WebCore/PAL/pal/spi/mac/QuarantineSPI.h): `DOWNLOAD=0x0001`, `SANDBOXED=0x0002`, `HARD=0x0004`, `USER_APPROVED=0x0040`. The raw flags field is retained, including other bits. Numeric fields must be unsigned hexadecimal when present; flags must not be empty. Rejected signed, malformed, or overlong fields produce an invalid-data marker with the original bytes in hex under the ordinary content budget. They never produce approval labels from signed integer bit tests. This metadata is mutable and should be corroborated; approval alone is not proof of execution.

### Static rules

| Rule | Meaning and limitations |
| --- | --- |
| `NS-INFO` | Linux `trusted.*` or `security.*`; informational context, excluded from threat-detection counts |
| `WATCH-KEY` | Project seed watch list: `user.ai`, `user.payload`, `user.data`; an investigation-specific heuristic, not an attributed IOC feed |
| `SUSP-KEY` | Key contains a configured token such as `payload`, `loader`, `shell`, `exec`, `beacon`, or `c2` |
| `EXEC-MAGIC` | Value starts with configured ELF, MZ, selected Mach-O/FAT, or `#!/` prefixes |

Namespace information alone is not highlighted as a threat. Linux uses `security.*` for legitimate SELinux labels and file capabilities; permissions depend on the attribute and security policy. See [xattr(7)](https://www.man7.org/linux/man-pages/man7/xattr.7.html).

Rules inspect names and at most four prefix bytes. No regular expressions run against attribute values. Name heuristics have false positives; encoded, compressed, encrypted, or differently named payloads can evade these rules. A clean result is not proof that no data is hidden. The rule tables are intentionally easy to extend for a case.

### Entropy and mtime

Entropy ranges from 0 to 8 bits per byte. Values above 7 are highlighted, but compressed legitimate data can also have high entropy, and small samples are unreliable. Entropy is not a malware verdict or a probability of compromise. Values above the storage limit use at most the first 4 MiB for optional entropy analysis.

The `-t` option concerns file or directory **mtime**, not EA write time. Future mtimes also meet its age comparison. All report timestamps are UTC. Use the mtime signal only as corroborating context.

## Resource limits

Limits are module-level constants. Attribute buffers, result counts, rendering, and traversal have explicit budgets. These are not a universal bound on total process RSS or scan duration; filesystem and interpreter internals consume additional resources.

| Constant | Default |
| --- | --- |
| `MAX_EA_SIZE` | 10 MiB stored value |
| `MAX_EA_DETECT_SIZE` | 64 MiB transient read |
| `MAX_XATTR_LIST_SIZE` | 1 MiB per-object attribute-name list |
| `MAX_PLIST_SIZE` | 1 MiB parsed binary plist input |
| `MAX_CONTENT_CHARS` | 20 Mi characters decoded content |
| `MAX_TOTAL_VALUE_BYTES` | 128 MiB conservative raw-value plus decoded-string accounting |
| `MAX_RESULTS` | 100,000 attribute rows |
| `MAX_FILES` | 1,000,000 non-directory candidate entries |
| `MAX_DIRECTORIES` | 100,000 opened directory candidates, including root |
| `MAX_ENTRIES` | 2,000,000 observed entries, including root and skips |
| `MAX_TRAVERSAL_DEPTH` | 64 levels below root |
| `MAX_SCAN_ERRORS` | 10,000 stored diagnostics per error/skip category; further items counted |
| `MAX_ENTROPY_SAMPLE_BYTES` | 4 MiB for transient oversized values |
| `MAX_QUARANTINE_HEX_CHARS` | 32 characters per numeric quarantine field |
| `MAX_PLIST_RENDER_CHARS` | 256 Ki characters |
| `MAX_PLIST_NODES` | 50,000 parser objects and render visits |
| `MAX_PLIST_DEPTH` | 32 levels |
| `MAX_PLIST_LEAF_CHARS` | 256 characters |
| `MAX_PLIST_LEAF_BYTES` | 128 bytes |
| `MAX_RENDER_CONTENT_CHARS` | 4,096 source characters, terminal only |
| `MAX_BINARY_PREVIEW_BYTES` | 256 bytes inspected for the ASCII screen preview |
| `MAX_BINARY_PREVIEW_CHARS` | 50 characters per compact HEX/ASCII preview field, before the `...` suffix |

`XATTR_RETRIES=3` bounds retries when an attribute changes size. Collection/traversal limits force exit `2`. Value rendering/storage limits annotate the row and manifest; only an unread value makes coverage incomplete. Depth-limited subtrees are recorded as errors while eligible siblings can still be processed. Global row/byte exhaustion stops further traversal after retaining accepted rows.

## Streams and exit codes

Results, summary, and report-created messages go to stdout. Errors and policy skips go to stderr. The static banner also goes to stderr when it is a terminal; redirected stderr contains diagnostics only.

```sh
python3 xtt.py -d /evidence > findings.txt 2> diagnostics.txt
```

| Exit | Meaning |
| --- | --- |
| `0` | Scoped collection completed; inspect skips and content statuses before drawing conclusions |
| `1` | Output pipe closed early |
| `2` | Rejected invocation, unsupported runtime, scan/read limit or error, or report-bundle failure |

## Development

```sh
python3 -m unittest discover -s tests -v
python3 tools/build_release.py
```

See [TESTING.md](TESTING.md), [CHANGELOG.md](CHANGELOG.md), [CONTRIBUTING.md](CONTRIBUTING.md), and [SECURITY.md](SECURITY.md). GitHub CI tests supported Python branches on macOS and Linux after the release contents are uploaded to the repository root.

## License and references

MIT. See [LICENSE.txt](LICENSE.txt).

- [MITRE ATT&CK T1564.014](https://attack.mitre.org/techniques/T1564/014/)
- [Linux xattr documentation](https://www.man7.org/linux/man-pages/man7/xattr.7.html)
- [Apple quarantine flag definitions](https://github.com/apple-oss-distributions/WebKit/blob/main/Source/WebCore/PAL/pal/spi/mac/QuarantineSPI.h)
- [Quarantine timestamp format](https://www.macforensics.app/en/artifacts/quarantine-events)
- [CPython plistlib advisory](https://mail.python.org/archives/list/security-announce%40python.org/thread/2X5IBCJXRQAZ5PSERLHMSJFBHFR3QM2C/)
