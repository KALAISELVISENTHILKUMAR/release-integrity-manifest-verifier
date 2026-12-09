"""Read local release checksum CI requests as JSONL and emit an evidence gate per request."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys

from audit import artifact_path

MAX_EVENT = 8192
MAX_MANIFEST = 1024 * 1024
MAX_ITEMS = 1000
REQ = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}")
SHA = re.compile(r"[0-9a-f]{64}")


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def parse_json(raw):
    def pairs(rows):
        out = {}
        for key, val in rows:
            require(key not in out, f"duplicate JSON key: {key}")
            out[key] = val
        return out
    return json.loads(raw.decode("utf-8"), object_pairs_hook=pairs)


def fingerprint(info):
    return (info.st_dev, info.st_ino, info.st_size, info.st_ctime_ns, info.st_mtime_ns)


def read_regular(path, collect=False):
    require(path.is_file(), "input must be a regular file")
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        before = os.fstat(stream.fileno())
        require(stat.S_ISREG(before.st_mode), "input must be a regular file")
        if collect:
            payload = stream.read(MAX_MANIFEST + 1)
            require(len(payload) <= MAX_MANIFEST, "manifest exceeds size limit")
            digest.update(payload)
        else:
            payload = None
            for block in iter(lambda: stream.read(1024 * 1024), b""):
                digest.update(block)
        after = os.fstat(stream.fileno())
    require(fingerprint(before) == fingerprint(after) == fingerprint(path.stat()),
            "input changed while reading; finalize writes before sending a request")
    return digest.hexdigest(), after.st_size, payload


def verify_request(manifest_root, artifact_root, request):
    require(isinstance(request, dict) and set(request) == {"request_id", "manifest"},
            "request requires exactly request_id and manifest")
    manifest = artifact_path(manifest_root, request["manifest"])
    manifest_hash, _, body = read_regular(manifest, collect=True)
    data = parse_json(body)
    require(isinstance(data, dict) and set(data) in ({"artifacts"}, {"artifacts", "schema_version"}) and
            isinstance(data["artifacts"], list) and 1 <= len(data["artifacts"]) <= MAX_ITEMS,
            "manifest requires a nonempty artifacts array within the size limit")
    version = data.get("schema_version", 1)
    require(type(version) is int and version == 1, "unsupported manifest schema_version; expected 1")
    expected_by_path = {}
    for entry in data["artifacts"]:
        require(isinstance(entry, dict) and set(entry) in ({"path", "sha256"}, {"path", "sha256", "size_bytes"}), "invalid manifest entry")
        raw, expected = entry["path"], entry["sha256"]
        path = artifact_path(artifact_root, raw)
        require(path != manifest, "manifest may not verify itself")
        require(raw not in expected_by_path and isinstance(expected, str) and SHA.fullmatch(expected),
                f"duplicate path or invalid SHA-256: {raw}")
        expected_size = entry.get("size_bytes")
        require("size_bytes" not in entry or (type(expected_size) is int and expected_size >= 0),
                f"size_bytes must be a nonnegative integer: {raw}")
        expected_by_path[raw] = (path, expected, expected_size)

    checks = []
    for raw, (path, expected, expected_size) in sorted(expected_by_path.items()):
        result = {"path": raw, "expected_sha256": expected}
        if not path.is_file():
            checks.append({**result, "observed_sha256": None, "bytes": None,
                           "status": "missing-regular-file"})
            continue
        digest, size, _ = read_regular(path)
        status = ("size-mismatch" if expected_size is not None and size != expected_size else
                  "match" if expected == digest else "sha256-mismatch")
        checks.append({**result, "observed_sha256": digest, "bytes": size, "status": status})
    return {"decision": "pass" if all(c["status"] == "match" for c in checks) else "block",
            "manifest_sha256": manifest_hash, "checks": checks}


def run(input_stream, output_stream, manifest_root, artifact_root):
    seen, worst, consumed = set(), 0, False
    while line := input_stream.readline(MAX_EVENT + 1):
        rid, consumed = None, True
        try:
            if len(line) > MAX_EVENT:
                while line and not line.endswith(b"\n"):
                    line = input_stream.readline(MAX_EVENT + 1)
                raise ValueError("CI request exceeds size limit")
            event = parse_json(line)
            identity = event.get("request_id") if isinstance(event, dict) else None
            require(isinstance(identity, str) and REQ.fullmatch(identity), "invalid request ID")
            rid = identity
            require(rid not in seen, "duplicate request ID")
            seen.add(rid)
            result = verify_request(manifest_root, artifact_root, event)
            worst = max(worst, int(result["decision"] == "block"))
        except (OSError, UnicodeError, ValueError, TypeError, KeyError) as exc:
            result = {"decision": "invalid", "error": str(exc)}
            worst = 2
        print(json.dumps({"request_id": rid, **result}, sort_keys=True), file=output_stream, flush=True)
    if not consumed:
        print('{"request_id":null,"decision":"invalid","error":"no requests supplied"}',
              file=output_stream, flush=True)
        return 2
    return worst


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest-root", required=True, help="local root containing trusted manifests")
    parser.add_argument("--artifact-root", required=True, help="local root containing candidate artifacts")
    args = parser.parse_args()
    try:
        root = Path(args.artifact_root).resolve(strict=True)
        manifests = Path(args.manifest_root).resolve(strict=True)
        require(root.is_dir() and manifests.is_dir(), "roots must be existing directories")
    except (OSError, ValueError) as exc:
        print(f"Cannot start integrity verifier: {exc}", file=sys.stderr)
        return 2
    return run(sys.stdin.buffer, sys.stdout, manifests, root)


if __name__ == "__main__":
    sys.exit(main())
