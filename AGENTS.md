# XTT contributor guidance

The active release is 1.4.0. `xtt.py` is the canonical scanner and `README.md` is its documentation. The release is a single-file, standard-library-only utility for macOS and Linux on security-patched CPython 3.11+.

Preserve the scan, decode, render, and export boundaries. Never execute evidence. Keep all libc buffer probes, retry limits, binary-plist validation, render budgets, and terminal/CSV sanitization. Do not replace bounded plist rendering with unrestricted `repr()`.

Traversal uses verified descriptors and streaming `os.scandir()` iterators with explicit file, directory, entry, and depth limits. Root and nested directory EAs are in scope. Policy skips and genuine errors must remain distinct and visible.

Reports are CSV + JSON bundles created exclusively through a pinned parent directory descriptor outside the evidence tree. Preserve rollback on handled failures, the CSV digest, zero-result reports, content statuses, and honest coverage reporting. Do not claim atomic acquisition or absolute safety against concurrent live-filesystem changes.

Run `python3 -m unittest discover -s tests -v` for behavior/security changes. Update README and regression tests alongside changed limits, flags, schema, or decoders. Run `python3 tools/build_release.py` to create an allowlisted upload archive; do not package caches, virtual environments, case evidence, or generated reports. CI tests native platform behavior on macOS and Linux.

See `SECURITY.md` for vulnerability reporting and runtime security requirements. Do not publish or push changes unless the user has authorized that action.
