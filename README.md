# Release Integrity Manifest Verifier

[Open the live browser tool](https://kalaiselvisenthilkumar.github.io/release-integrity-manifest-verifier/). Checks a manifest against selected local artifacts without uploading files. It operates while open and is not an always-on service.

## Why it exists

A release file can change after packaging or be missing from a local release bundle. Hashes the local regular files named in an independently trusted checksum manifest and reports a missing file or mismatch. It rejects unnormalized paths, parent traversal, symlink paths, and duplicate entries.

## Setup and run

Use Python 3.10+ from the repository root. No packages, credentials, or network access are required.

```sh
python3 audit.py sample.json --root .
python3 -m unittest discover -v
```

The synthetic artifact matches its SHA-256 manifest and shows an empty findings list. Change the bytes in a disposable copy to see a mismatch. The output is deterministic JSON. Exit **0** means no findings, **1** means found policy violations or issues, and **2** means invalid arguments or input that could not be evaluated.

## Scope and limitations

This does not sign, authenticate attestations, or verify SLSA provenance. Obtain the manifest through a trusted channel; replacing both artifact and manifest defeats this check. Use only on a stable local directory, not one another process is changing during verification.

AI-assisted portfolio starter with synthetic fixtures. Runs locally and on pushes to `main`. See [hosted verification](https://github.com/KALAISELVISENTHILKUMAR/release-integrity-manifest-verifier/actions/runs/48474899107) for the 13 tests and the changed/missing artifact checks. This is CI, not a production deployment.

## Continuous local CI request stream

`verify_stream.py` checks actual on-disk artifact bytes on demand. A CI worker sends JSON Lines on stdin and reads one flushed gate decision per request; the worker can continue submitting requests while the same verifier process is alive. The operator selects the trusted manifest root and candidate artifact root. Their separation helps preserve the trust boundary, but is not authorization or isolation on its own.

```sh
printf '%s\n' '{"request_id":"build-1","manifest":"sample.json"}' |
  python3 verify_stream.py --manifest-root . --artifact-root .
python3 stream_demo.py
python3 -m unittest discover -v
```

The accompanying demo uses separate temporary directories and keeps **one live process** through four requests: approved release passes, one file's changed bytes block, a missing file blocks, then the updated files pass against a newly produced manifest. It leaves the repository fixture untouched. Use the operator's trusted packaging process to provide a new manifest in real CI; never automatically regenerate the expected manifest from untrusted candidate bytes just to make a gate pass.

Each response includes the request ID and `pass`, `block` or `invalid`. For valid inputs it records the hash of the manifest bytes and a check list with expected digest, observed digest and byte length for each artifact. Paths must be normalized and local to their selected roots; symlinks, duplicate keys, duplicate paths, unexpected fields and seriously oversized inputs are refused. Individual failures do not end the stream. At EOF, exit **0** if all requests passed, **1** if any blocked and none was invalid, and **2** if any was invalid or the session had no requests. Publish files by atomic replacement before queuing checks. A detected write during hashing fails closed, but this is not a filesystem sandbox for hostile concurrent writers and does not verify signatures or provenance.
