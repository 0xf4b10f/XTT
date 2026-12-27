# Changelog

## 1.4.0

### Added

- Compact two-line binary previews: `HEX:` and `ASCII:`, each with up to 50 preview characters and `...` only when the field exceeds that limit; `--binary-view hex` restores detailed hex display. CSVs retain bounded hex content.
- TTY-only version/author banner on stderr, with ASCII glyph fallback for limited terminal encodings.
- `--no-color` for both banner and results, alongside existing `NO_COLOR` support. No AI prompt scanner is included.
- Extended-attribute collection for the scan root and nested directories.
- Streaming descriptor-based traversal with directory, total-entry, and depth budgets.
- A JSON manifest alongside every CSV, including coverage, errors, skips, options, limits, timestamps, content statuses, and CSV SHA-256.
- Header-only CSV output for zero-result scans.
- Appended CSV columns: `entry_type`, `value_size`, `content_status`.
- Standard-library regression tests and a pinned GitHub Actions matrix for macOS/Linux.
- An allowlisted release builder producing a ZIP, per-file checksums, and archive checksum.

### Fixed

- `--no-color` also disables Python 3.14+ argparse help colors when the environment forces color.
- NUL-bearing generic metadata is represented as binary rather than flooding the screen with escaped null characters.
- Signed and malformed quarantine numeric fields no longer produce approval labels; rejected values retain their original bytes under the content budget.
- Quarantine EA timestamps now use Unix seconds directly and display UTC.
- Quarantine approval now maps to `0x0040`; `0x0001` is download status.
- Report creation uses a pinned output-parent descriptor, preventing redirection by parent symlink replacement.
- CSV and manifest are reserved exclusively and removed together on handled write failures.
- Binary-plist trailer validation precedes parsing; leaf and depth truncation are explicit.
- Unread oversized values force incomplete coverage and exit `2`.
- Invalid mtime conversion is recorded instead of aborting collection.

### Changed

- Requires security-patched CPython 3.11+. Python 3.6 through 3.10 support is removed.
- Existing CLI flags remain available. CSV consumers should select columns by header rather than fixed column count.
- File and directory mtimes use UTC rather than local time.
- Linux namespace findings are informational (`NS-INFO`) and excluded from threat-detection counts.
- Project key heuristics are labelled `WATCH-KEY`; they are not an attributed known-malware list.
- Documentation qualifies entropy, live-filesystem safety, content retention, and acquisition limitations.
- Internal Python report helper signatures changed; these are not a stable public API.

## 1.3.0

Historical baseline: descriptor-based xattr reads, bounded decoding/rendering, static T1564.014 rules, and hardened terminal/CSV output. Historical source snapshots remain unchanged in the local versioned workspace.
