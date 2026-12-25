"""Build three local candidate archives from a clean Git commit. No uploads or tagging."""

import argparse
import hashlib
import io
import json
import subprocess
from pathlib import Path, PurePosixPath
from zipfile import ZIP_DEFLATED, ZipFile, ZipInfo

ROOT = Path(__file__).resolve().parents[1]
VERSION = "0.1.0"
OFFLINE = (
    "benchmarks/web/inspect.js",
    "config/lab-policy.json",
    "docs/analyst-brief.md",
    "fixtures/public/",
    "docs/releases/offline.md",
)
BENCHMARK = (
    "backend/",
    "benchmarks/web/expected/",
    "benchmarks/identity/",
    "benchmarks/endpoint/",
    "benchmarks/detection/",
    "compose.yaml",
    "config/",
    "fixtures/",
    "schemas/",
    "scripts/benchmark.py",
    "scripts/score.py",
    "scripts/setup_lab.py",
    "scripts/role.sql",
    "docs/evaluation/",
    "docs/releases/benchmark.md",
)
BLOCKED = {
    "private",
    "held-out",
    "captures",
    "exports",
    "reports",
    "secrets",
    "node_modules",
    ".venv",
    ".git",
    "dist",
    "build",
    "__pycache__",
    "interview-notes",
}


def git(*args):
    return subprocess.check_output(["git", *args], cwd=ROOT)


def allowed(name):
    path = PurePosixPath(name)
    return (
        (
            len(path.parts) == 1
            or path.parts[0]
            in {
                ".github",
                "backend",
                "benchmarks",
                "config",
                "docs",
                "fixtures",
                "frontend",
                "schemas",
                "scripts",
                "tests",
            }
        )
        and not path.is_absolute()
        and name == path.as_posix()
        and "\\" not in name
        and ":" not in name
        and ".." not in path.parts
        and all(
            part.lower() not in BLOCKED
            and (not part.lower().startswith(".env") or part == ".env.example")
            for part in path.parts
        )
        and path.suffix.lower()
        not in {".pem", ".key", ".dump", ".log", ".pcap", ".pcapng", ".zip", ".sqlite", ".evtx"}
    )


def archive(source, paths, prefix):
    stream = io.BytesIO()
    with ZipFile(stream, "w") as out:
        for name in sorted(paths):
            entry = ZipInfo(f"{prefix}/{name}")
            entry.create_system = 3
            entry.external_attr = 0o100644 << 16
            out.writestr(entry, source.read(name), compress_type=ZIP_DEFLATED)
    raw = stream.getvalue()
    with ZipFile(io.BytesIO(raw)) as check:
        if check.testzip() or set(check.namelist()) != {f"{prefix}/{name}" for name in paths}:
            raise ValueError("Archive integrity check failed")
    return raw


def build():
    if git("status", "--porcelain", "--untracked-files=all"):
        raise SystemExit("Use a clean candidate checkout")
    commit = git("rev-parse", "HEAD").decode().strip()
    tracked = set()
    for row in git("ls-tree", "-r", "-z", commit).decode().split("\0"):
        if not row:
            continue
        meta, name = row.split("\t", 1)
        if not meta.startswith("100644 blob ") or not allowed(name):
            raise SystemExit("Review unsupported or private paths before packaging")
        tracked.add(name)
    files = {}
    with ZipFile(io.BytesIO(git("archive", "--format=zip", commit))) as source:
        if {i.filename for i in source.infolist() if not i.is_dir()} != tracked:
            raise SystemExit("Archive differs from the tracked file set")
        for label, specs in (("lab", ("",)), ("offline", OFFLINE), ("benchmark", BENCHMARK)):
            selected = {
                n
                for n in tracked
                if any(n.startswith(s) if not s or s.endswith("/") else n == s for s in specs)
            }
            if label == "offline" and any("expected" in n for n in selected):
                raise SystemExit("Offline exercise includes a scoring key")
            prefix = f"Cyber-Analyst-{VERSION}-{label}"
            files[prefix + ".zip"] = archive(source, selected, prefix)
    manifest = dict(
        commit=commit,
        proposed_tag="v" + VERSION,
        status="local candidate",
        schema="010",
        archives={
            name: dict(sha256=hashlib.sha256(body).hexdigest(), bytes=len(body))
            for name, body in files.items()
        },
    )
    files["manifest.json"] = (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode()
    return commit, files


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--check", action="store_true", help="Rebuild in memory and compare every byte"
    )
    args = parser.parse_args()
    commit, files = build()
    output = ROOT / "private" / "release" / commit
    if not args.check:
        output.mkdir(parents=True, exist_ok=False)
        for name, data in files.items():
            with (output / name).open("xb") as handle:
                handle.write(data)
    if set(output.iterdir()) != {output / name for name in files} or any(
        (output / name).read_bytes() != body for name, body in files.items()
    ):
        raise SystemExit("Local candidate package mismatch")
    print("Verified three archives and manifest in", output.relative_to(ROOT).as_posix())


if __name__ == "__main__":
    main()
