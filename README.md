# Secrets Preflight

**Local source-tree and single-blob credential-pattern preflight.** Review potential credential material before a release without uploading code or printing matched values. This is deliberately a small transparent heuristic, not a comprehensive secret-scanning engine.

## Quick start

Python 3.10+; standard library only. Scan a trusted working directory:

```sh
python3 secrets_preflight.py tree .
python3 -m unittest discover -s tests -v
```

For a specific historical Git blob, you can explicitly feed it on stdin from your local repository. No Git process is started by this tool:

```sh
git show HEAD:config/example.env | python3 secrets_preflight.py stdin --label 'HEAD:config/example.env'
```

The stdin command is history-ready for individual caller-selected blobs, **not a scan of complete Git history**. Ensure the producer succeeded; use `set -o pipefail` in shells that support it. Never send historical raw content to remote services, and choose a non-sensitive label. The scanner emits location, line number and rule ID only; it does not emit credential values or source snippets. Example JSON (fictional):

```json
{
  "status": "findings",
  "findings": [{"location": "example.cfg", "line": 4, "rule": "credential-assignment"}]
}
```

Actual reports also show files scanned, intentional skips, and incomplete scan warnings.

| Exit | Interpretation |
|---|---|
| 0 | No rules matched in inspected text. Not proof of absence. |
| 1 | One or more rule matches; investigate locally. |
| 2 | Incomplete scan (resource size/cap, invalid input, unreadable data) or CLI failure. |

Rules are bounded to plausible GitHub-style tokens, AWS-style access IDs, generic secret-token shapes, PEM private key headers, and recognizable assignment names with non-placeholder values. The detector is intentionally heuristic; matches are not verified credentials. It recognizes obvious blank/safe example values and common environment-variable indirection. It does not validate tokens, decode obfuscation, infer entropy, test providers, revoke secrets, edit files or change Git history.

## Coverage and limitations

- Each input: up to 1 MiB; at most 20,000 attempted files, 100,000 entries, 1,000 findings. Size/limit or unreadable content marks the scan incomplete.
- Skips symlinks, non-regular files, binary/non-UTF-8 files, and common dependency/build directories. Their content is **not assessed**; inspect skip counts. Working-tree scans deliberately do not inspect `.git`.
- Case-sensitive provider shapes and bounded, generic assignment heuristics may miss unusual formats, multiline assignments, encodings or newly issued token types. Prefix-like strings can yield false positives. Ignore rules are illustrative, not a credential validity check.
- Paths and caller labels are reported; don't put confidential values in file or directory names or labels. The process requires read access and should run only on a trusted, stable source tree. It is not a hostile-filesystem sandbox.
- A credential exposed previously should be treated as compromised even if removed from the latest commit: consult the actual issuer to rotate or revoke it, review usage, and handle history separately with appropriate authorization.

Tests use deliberately fabricated strings generated from pieces. They contain no live tokens. No network, credentials, telemetry or dependencies.

MIT license; see LICENSE.
