# Release Integrity Manifest Verifier

Compare local release artifacts against an independently trusted SHA-256 manifest, before publishing or installing a release. The CLI reports missing files, changed sizes, and checksum mismatches. It reads only the files named in the manifest; normalized relative paths, no duplicate keys or entries, and no symlinks are required.

## Run

Python 3.10 or later. No packages, networking or credentials.

```sh
python audit.py sample.json --root .
python -m unittest discover -v
```

The synthetic sample produces `{"findings": []}` and exits 0. Change the artifact bytes in a disposable copy to see a finding and exit 1. Invalid manifests or unreadable inputs exit 2 with a diagnostic on stderr. These distinct exit codes let CI pipelines block a release when necessary.

## Manifest

Use the included sample as a template. A manifest contains an `artifacts` array of objects with `path` (relative POSIX path) and `sha256` (64 lowercase hexadecimal characters). Optional `size_bytes` catches obvious changes before hashing; optional `schema_version` must be integer 1. The verifier compares only the files listed, not any unlisted artifacts in the release directory.

## Trust boundary

This is a content check, not signing, trusted-time proof, or SLSA provenance verification. Obtain the original manifest independently; replacing both the artifact and manifest defeats the check. Verify only a stable copy that another process cannot change during verification. The sample is synthetic and this is an AI-assisted portfolio reference, not a production deployment.
