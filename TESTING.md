# Validation

## Run the suite

From the release/repository root:

```sh
python3 -m unittest discover -s tests -v
```

The suite uses the standard library, temporary directories, and synthetic EAs. Native fixture attributes are written through libc on macOS and Linux. No root access, pip packages, or network is required. Native EA tests skip only when the fixture filesystem explicitly reports lack of xattr support; other errors fail the test.

## Coverage

- Quarantine Unix-epoch conversion, UTC formatting, approval flags, and hostile numeric fields.
- Signed/malformed quarantine rejection, raw-byte retention after numeric-limit rejection, content-budget disclosure, and CSV/manifest consistency.
- Banner routing, redirected output, ASCII-only terminals, global `--no-color`, `NO_COLOR`, help/version handling, and rejection of the excluded AI scan option.
- Binary-plist validation, malformed trailers, shared references, leaf/depth truncation, and content-status integrity.
- Terminal controls, Unicode separators, surrogates, and CSV formulas.
- Aligned two-line HEX/ASCII previews with 50-character limits and conditional `...` suffixes, including exact-limit boundaries, omission of binary gaps, control-character safety, literal-text classification, NUL-bearing values, hex-view selection, and unchanged hex retention in CSV.
- Native EAs on regular files, the root directory, and nested directories.
- Symlinks, FIFOs, inode changes, target replacement, read errors, retries, and attribute-name limits.
- File, directory, total-entry, depth, and result budgets.
- Oversized unread/transient values and detection coverage.
- Empty reports, CSV/JSON metadata and digest, restrictive permissions, and descriptor cleanup.
- Existing artifacts, output-parent aliases, parent-symlink swaps, and a parent renamed into evidence before export.
- CSV/manifest write failures, rollback, and post-validation name conflicts.
- Rejected CLI invocations and version output.

## Local execution

Release preparation, last rerun on 2026-12-27, produced these local results:

| Platform | Interpreter | Result |
| --- | --- | --- |
| macOS | CPython 3.14.11 | 60 tests passed, zero skipped |
| macOS | CPython 3.15.3 | 60 tests passed, zero skipped |

Python 3.11 syntax compatibility and local Markdown links were also checked. The CI workflow is configuration, not evidence of a completed remote run.

GitHub Actions covers Python 3.11 through 3.15 on `ubuntu-latest` and 3.13 through 3.15 on `macos-latest`. The macOS 3.11/3.12 installers selected by setup-python are below XTT's security patch minimums, so those two combinations are excluded. Their runtime security checks remain enforced. Linux and the other interpreter branches were not executed in the local environment.

## Limits of validation

This suite is not a full security audit, a performance benchmark, a test of every filesystem or mount policy, or a guarantee against concurrent privileged changes. The manifest describes observed scoped collection, not an atomic acquisition. Read [SECURITY.md](SECURITY.md) and the README's evidence-safety notes before forensic use.
