# Uploading XTT 1.4.0 to GitHub

## Package layout

This directory is a standalone repository-root payload:

```text
xtt.py
README.md
LICENSE.txt
CHANGELOG.md
SECURITY.md
CONTRIBUTING.md
TESTING.md
RELEASE.md
AGENTS.md
.gitignore
.github/dependabot.yml
.github/workflows/ci.yml
tests/test_xtt.py
tools/build_release.py
```

The builder adds `SHA256SUMS` inside the ZIP and writes a separate archive `.sha256` beside it. No third-party dependencies, requirements file, virtual environment, build backend, or install step is needed.

## Validate and build

From this directory:

```sh
python3 -m unittest discover -s tests -v
python3 xtt.py --version
python3 tools/build_release.py --output dist
```

The builder produces `dist/XTT-v1.4.0.zip` and `dist/XTT-v1.4.0.zip.sha256`. It packages only the allowlisted files above and refuses symlinked source files/directories. ZIP metadata is fixed for reproducible archives from identical source bytes.

Verify the archive from its output directory:

```sh
shasum -a 256 -c XTT-v1.4.0.zip.sha256
```

After extraction, verify the per-file `SHA256SUMS` from inside `XTT-v1.4.0/` with the same command pattern. Checksums establish byte consistency, not publisher authenticity.

## Update the published repository

Use a separate, genuine Git checkout of `https://github.com/0xf4b10f/XTT`. This local version-snapshot workspace is not itself a Git repository.

1. Create a release branch in that checkout.
2. Copy the **contents** of this directory, including `.github/` and `.gitignore`, into the checkout root. Alternatively, copy the contents of the extracted `XTT-v1.4.0/` archive. Exclude generated `dist/` and caches.
3. Inspect `git status` and the diff. Resolve stale tracked release files deliberately; copying new files does not remove obsolete files automatically. Keep historical source available through Git history/tags, and exclude local drafts, virtual environments, case reports, and test evidence.
4. Run the tests in the checkout, commit the reviewed changes, and push the branch when authorized.
5. Open a pull request and wait for the macOS/Linux CI matrix. GitHub only discovers this workflow at repository-root `.github/workflows/ci.yml`; merely uploading the entire `v1.4.0/` folder under another directory will not activate it.
6. After merging, tag the validated commit `v1.4.0` and create a GitHub release. Use the 1.4.0 section of `CHANGELOG.md` as the release description and attach the ZIP and archive checksum.

No GitHub push, pull request, tag, or release is performed by the local builder. CI also does not publish releases automatically.

## Compatibility notes for the release description

- Existing CLI options are retained.
- A version/author banner appears only on terminal stderr. `--no-color` disables both banner and results colors; piped stdout and report files stay banner-free.
- Binary fallback values use two compact screen lines, `HEX:` and `ASCII:`, each showing up to 50 characters, with `...` only when that field exceeds the limit; `--binary-view hex` selects detailed output. The CSV retains bounded hex rather than the lossy preview.
- CPython 3.11+ with the documented security patches is required; 3.6 through 3.10 support is removed.
- CSVs append three columns, and `-w` now always creates a CSV plus a JSON manifest, including when no EAs were found.
- Directory EAs now contribute rows and coverage statistics.
- Quarantine decoding and UTC timestamps are corrected.
- Linux namespace information is separated from threat detections.

## Validation status

See [TESTING.md](TESTING.md) for executed local checks and the distinction between local results and configured CI. Do not describe the GitHub matrix as passed until its actual run completes.
