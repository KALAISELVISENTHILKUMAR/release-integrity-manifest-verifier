"""Compare named release artifacts against a trusted local SHA-256 manifest."""
import argparse
import hashlib
import json
from pathlib import Path, PurePosixPath
import re
import sys


def artifact_path(root, raw):
    if not isinstance(raw, str) or not raw or any(c in raw for c in ("\\", "\0", ":")):
        raise ValueError("artifact must be a relative POSIX path")
    path = PurePosixPath(raw)
    if raw != path.as_posix() or path.is_absolute() or ".." in path.parts or raw == ".":
        raise ValueError("artifact must be a normalized relative path")
    current = root
    for part in path.parts:
        current /= part
        if current.is_symlink():
            raise ValueError(f"symlink artifact path is unsupported: {raw}")
    return current


def reject_duplicate_fields(pairs):
    record = {}
    for key, value in pairs:
        if key in record:
            raise ValueError(f"duplicate JSON field: {key}")
        record[key] = value
    return record


def verify(root, data):
    artifacts = data.get("artifacts") if isinstance(data, dict) else None
    if isinstance(data, dict) and "schema_version" in data:
        version = data["schema_version"]
        if type(version) is not int or version != 1:
            raise ValueError("unsupported manifest schema_version; expected 1")
    if not isinstance(artifacts, list) or not artifacts:
        raise ValueError("artifacts must be a nonempty array")
    findings, seen = [], set()
    for record in artifacts:
        if not isinstance(record, dict):
            raise ValueError("invalid artifact entry")
        raw, expected = record.get("path"), record.get("sha256")
        path = artifact_path(root, raw)
        if raw in seen or not isinstance(expected, str) or not re.fullmatch("[a-f0-9]{64}", expected):
            raise ValueError(f"duplicate path or invalid SHA-256: {raw}")
        if "size_bytes" in record and (type(record["size_bytes"]) is not int or record["size_bytes"] < 0):
            raise ValueError(f"size_bytes must be a nonnegative integer: {raw}")
        seen.add(raw)
        if not path.is_file():
            findings.append({"path": raw, "reason": "missing-regular-file"})
            continue
        if "size_bytes" in record and path.stat().st_size != record["size_bytes"]:
            findings.append({"path": raw, "reason": "size-mismatch"})
            continue
        digest = hashlib.sha256()
        with path.open("rb") as stream:
            for block in iter(lambda: stream.read(1048576), b""):
                digest.update(block)
        if digest.hexdigest() != expected:
            findings.append({"path": raw, "reason": "sha256-mismatch"})
    return sorted(findings, key=lambda row: row["path"])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("manifest")
    parser.add_argument("--root", required=True, help="local artifact directory")
    args = parser.parse_args()
    try:
        root = Path(args.root).resolve(strict=True)
        if not root.is_dir():
            raise ValueError("root must be a directory")
        text = Path(args.manifest).read_text(encoding="utf-8")
        findings = verify(root, json.loads(text, object_pairs_hook=reject_duplicate_fields))
    except (OSError, ValueError, RecursionError, RuntimeError) as exc:
        print(f"Cannot verify release: {exc}", file=sys.stderr)
        return 2
    print(json.dumps({"findings": findings}, indent=2, sort_keys=True))
    return int(bool(findings))


if __name__ == "__main__":
    sys.exit(main())
