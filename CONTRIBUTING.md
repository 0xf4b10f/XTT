# Contributing

Keep the runtime a single standard-library-only Python file. Preserve scan, decode, and output separation. Describe the concrete problem, changed behavior, and validation in each pull request.

Run from the repository root:

```sh
python3 -m unittest discover -s tests -v
python3 xtt.py --help
python3 tools/build_release.py
```

Changes to traversal, output creation, sanitization, decoding, or coverage need regression tests with synthetic fixtures. Cover macOS and Linux behavior where applicable. Native tests must not require root or a network connection. Never commit real evidence, credentials, generated case reports, virtual environments, or caches.

Put tunable rule data in module-level tables. Document provenance and expected false positives. Any new evidence-driven work needs explicit budgets, and any new surfaced field needs output sanitization. Update README limits and report schema documentation when behavior changes.

Report security concerns according to [SECURITY.md](SECURITY.md).
