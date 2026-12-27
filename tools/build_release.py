"""Build an allowlisted, reproducible GitHub upload ZIP using the standard library."""

import argparse
import ast
import hashlib
import os
from pathlib import Path
import tempfile
import zipfile


ROOT = Path(__file__).resolve().parents[1]
FILES = (
    "xtt.py", "README.md", "LICENSE.txt", "CHANGELOG.md", "SECURITY.md",
    "CONTRIBUTING.md", "TESTING.md", "RELEASE.md", "AGENTS.md", ".gitignore",
    ".github/dependabot.yml", ".github/workflows/ci.yml",
    "tests/test_xtt.py", "tools/build_release.py",
)


def version():
    tree = ast.parse((ROOT / "xtt.py").read_text(encoding="utf-8"))
    for node in tree.body:
        if isinstance(node, ast.Assign) and any(
            isinstance(target, ast.Name) and target.id == "VERSION" for target in node.targets
        ):
            value = ast.literal_eval(node.value)
            if isinstance(value, str) and all(part.isdigit() for part in value.split(".")):
                return value
    raise ValueError("scanner VERSION is missing or invalid")


def build(output):
    payload = {}
    for name in FILES:
        path = ROOT / name
        for component in (path, *path.parents):
            if component == ROOT:
                break
            if component.is_symlink():
                raise ValueError("refusing symlinked release input: " + name)
        if not path.is_file():
            raise ValueError("missing release input: " + name)
        payload[name] = path.read_bytes()
    checksums = "".join(
        "{}  {}\n".format(hashlib.sha256(payload[name]).hexdigest(), name)
        for name in sorted(payload)
    )
    payload["SHA256SUMS"] = checksums.encode("ascii")
    label = "XTT-v" + version()
    output = Path(output).resolve()
    output.mkdir(parents=True, exist_ok=True)
    archive = output / (label + ".zip")
    fd, temporary = tempfile.mkstemp(prefix=".xtt-release-", suffix=".zip", dir=output)
    os.close(fd)
    try:
        with zipfile.ZipFile(temporary, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as handle:
            for name in sorted(payload):
                info = zipfile.ZipInfo(label + "/" + name, date_time=(2026, 12, 26, 0, 0, 0))
                info.create_system = 3
                info.external_attr = 0o100644 << 16
                info.compress_type = zipfile.ZIP_DEFLATED
                handle.writestr(info, payload[name], compresslevel=9)
        os.replace(temporary, archive)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)
    digest = hashlib.sha256(archive.read_bytes()).hexdigest()
    checksum = archive.with_suffix(archive.suffix + ".sha256")
    checksum.write_text("{}  {}\n".format(digest, archive.name), encoding="ascii")
    print(archive)
    print(checksum)
    return archive


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=ROOT / "dist")
    args = parser.parse_args()
    build(args.output)


if __name__ == "__main__":
    main()
