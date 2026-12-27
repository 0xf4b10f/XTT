# Security

## Supported release

Security fixes target the current 1.4.x line. Historical drafts and earlier snapshots are not the supported implementation.

## Reporting a vulnerability

Use the repository's private vulnerability reporting feature if enabled:

https://github.com/0xf4b10f/XTT/security/advisories/new

If unavailable, open a public issue requesting a private contact channel without publishing sensitive evidence or exploit details. No private contact address is assumed by this document. Include the XTT/Python versions, operating system, filesystem, minimal synthetic reproduction, expected behavior, and observed impact. Do not upload case evidence or personal data.

## Security boundaries

- Treat names and EA values as untrusted. Sanitize terminal and CSV fields, including errors and paths.
- Preserve descriptor-based reads, identity checks, bounded attribute reads, parser validation, render budgets, and streaming traversal.
- Do not follow evidence symlinks or intentionally open special files.
- Preserve exclusive report creation and pinned output-parent descriptors. Never overwrite existing CSVs or manifests.
- Do not add content regexes, execute evidence, deserialize arbitrary Python objects, or introduce network calls in the scanner.
- Verify coverage through the manifest and diagnostics. Skips, inaccessible namespaces, mutable live evidence, and value truncation are separate limitations.

Use read-only evidence or snapshots and a trusted report directory. A live filesystem can change between checks, including through privileged mount/rename operations. Stat/open identity checks cannot undo side effects of an adversarial object substitution before an open. XTT is a triage utility, not an acquisition or write-blocking product.

## Runtime and dependency review

The scanner and tests use only the Python standard library and the platform libc xattr interface. There is no pip installation step. A lack of third-party dependencies does not imply an absence of vulnerabilities in CPython, libc, or the filesystem.

The 1.4.0 preparation checked the known `plistlib` issue [CVE-2025-13837](https://www.cve.org/CVERecord?id=2025-13837). The runtime gate requires fixed patch levels for Python 3.11 through 3.14; binary-plist trailer work is also bounded before parsing. Install current security updates for the interpreter and OS.

GitHub Actions use full commit pins, read-only repository permissions, and disabled persisted checkout credentials. Dependabot is configured to propose action updates. Workflows use ordinary `pull_request`, not privileged `pull_request_target` execution of contributed code.

Testing and manual review are not a security certification. Local verification and unexecuted CI coverage are distinguished in [TESTING.md](TESTING.md).
