"""Show one running local verifier reacting to actual on-disk artifact changes."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile


def atomic(path, content):
    next_path = path.with_suffix(".pending")
    next_path.write_bytes(content)
    next_path.replace(path)


def manifest_for(local_dir):
    listed = []
    for name in ("app.txt", "metadata.txt"):
        payload = (local_dir / name).read_bytes()
        listed.append({"path": name, "sha256": hashlib.sha256(payload).hexdigest()})
    return (json.dumps({"artifacts": listed}, sort_keys=True) + "\n").encode()


def main():
    runner = Path(__file__).with_name("verify_stream.py").resolve()
    with tempfile.TemporaryDirectory() as workspace:
        assets = Path(workspace) / "candidate"
        manifests = Path(workspace) / "manifest"
        assets.mkdir()
        manifests.mkdir()
        atomic(assets / "app.txt", b"release contents v1\n")
        atomic(assets / "metadata.txt", b"package-channel: local\n")
        atomic(manifests / "approved.json", manifest_for(assets))
        with subprocess.Popen([sys.executable, str(runner), "--manifest-root", str(manifests),
                               "--artifact-root", str(assets)], stdin=subprocess.PIPE,
                              stdout=subprocess.PIPE, text=True) as process:
            def submit(request_id, expected):
                process.stdin.write(json.dumps({"request_id": request_id,
                                               "manifest": "approved.json"}) + "\n")
                process.stdin.flush()
                result = json.loads(process.stdout.readline())
                if result["request_id"] != request_id or result["decision"] != expected:
                    raise RuntimeError(f"Unexpected result for {request_id}: {result}")
                print(json.dumps(result, sort_keys=True))

            submit("approved-release", "pass")
            atomic(assets / "app.txt", b"release contents have changed\n")
            submit("changed-artifact", "block")
            (assets / "metadata.txt").unlink()
            submit("missing-artifact", "block")
            atomic(assets / "metadata.txt", b"package-channel: updated\n")
            atomic(manifests / "approved.json", manifest_for(assets))
            submit("new-local-manifest", "pass")
            process.stdin.close()
            if process.wait(timeout=5) != 1:
                raise RuntimeError("Expected aggregate block because two gates failed")


if __name__ == "__main__":
    main()
