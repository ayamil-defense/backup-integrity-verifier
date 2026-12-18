# Ayamil Defense · Backup Integrity Verifier

> Make a trusted inventory once. Verify that a later backup or restore still contains the same bytes.

![Python 3.11+](https://img.shields.io/badge/Python-3.11%2B-0552DF)
![Runtime dependencies](https://img.shields.io/badge/runtime%20dependencies-none-17191F)
![Operation](https://img.shields.io/badge/operation-local%20%26%20read--only-0F3CB0)

[Quick start](#quick-start) · [Reports and exit codes](#reports-and-exit-codes) · [Scope and limits](#scope-and-limits) · [Operating guide](docs/OPERATING-GUIDE.md) · [Tests](#run-the-tests)

## What it checks

The verifier inventories regular files and directories, including empty directories. It records each file's size and SHA-256 digest, then tells you what is missing, unexpected, content-changed, or has changed between a file and a directory. It streams file contents into the digest and never appends logs or writes to the tree. No agents, accounts, runtime dependencies, or network access are needed.

## Quick start

1. Clone the repository and enter its folder.
2. Install Python 3.11 or newer if your machine does not already have it. No package installation is required.
3. Make a manifest from a known-good copy. Save it **outside the backup tree**.
4. Verify a later restore against that manifest before relying on it.

### Linux or macOS

```sh
git clone https://github.com/ayamil-defense/backup-integrity-verifier.git
cd backup-integrity-verifier
python3 backup_integrity.py create examples/synthetic-backup > baseline.json
python3 backup_integrity.py verify examples/synthetic-backup baseline.json
python3 backup_integrity.py verify examples/synthetic-backup baseline.json --format json
```

### Windows PowerShell

```powershell
git clone https://github.com/ayamil-defense/backup-integrity-verifier.git
Set-Location backup-integrity-verifier
py -3 .\backup_integrity.py create .\examples\synthetic-backup | Out-File -Encoding ascii baseline.json
if ($LASTEXITCODE -ne 0) { throw 'Manifest creation failed' }
py -3 .\backup_integrity.py verify .\examples\synthetic-backup baseline.json --format json
$LASTEXITCODE
```

On Windows use the explicit encoding shown above. Legacy PowerShell output redirection can produce UTF-16. For production, write to a **new temporary filename** and keep it only if creation succeeds; do not redirect into your only existing trusted manifest. The bundled fixture is synthetic.

## Reports and exit codes

| Code | What it means | What to do |
|:---:|---|---|
| **0** | Created a complete manifest, or all eligible restore entries matched. | Keep the baseline protected; do an application-level restore test as well. |
| **1** | Verification finished and found differences. | Review each path and explain or repair the drift. |
| **2** | Verification was incomplete, or arguments/input were invalid. | Do not treat this as a clean comparison. Fix the cause and rerun. |

Text reports begin with `MATCH` or `DIFFERENT`. JSON reports have `status` of `match`, `different`, or `incomplete`. Complete reports include expected/actual entry counts, per-category counts, and sorted relative paths under `changes`. An incomplete report has a reason instead of partial diff counts.

| Difference | Definition |
|---|---|
| `missing` | In the manifest but absent from the restored tree. |
| `unexpected` | Found in the tree but absent from the manifest. |
| `changed` | Same path and file kind, with a different byte count or digest. |
| `type_changed` | A directory became a file, or the reverse. |

Manifests use the UTF-8 JSON schema `ayamil.backup-integrity/v1` with file rows containing `kind`, `size`, and `sha256`, or directory rows containing `kind` alone. Manifest paths are validated as portable relative names and never used to traverse the filesystem.

## Scope and limits

- Use only backups you own or are authorized to verify. Quiet the backup or restore first. Unexpected changes that are detected make the check incomplete; this is not an atomic snapshot or a defense against hostile concurrent writers.
- Linked and special entries are rejected, including symlinks, regular-file hard links, observed Windows reparse points, and different-device entries. This does not detect every same-device mount alias.
- Limits: 100,000 entries, 16 GiB total regular-file bytes, 64 MiB of manifest JSON and 64 path components. Names that collide under case folding or Unicode normalization are rejected.
- An attacker that can replace both the backup and its manifest can hide changes. A manifest is not a signature. Retain it independently and protect it from modification. File paths in reports can still be sensitive.
- The tool does not restore files, perform remediation, verify ACLs/timestamps/ownership, check application consistency, or find threats in file content.

## Run the tests

```sh
python3 -m unittest discover -s tests -v
python3 -m py_compile backup_integrity.py
```

On Windows use `py -3` in place of `python3`. See the [operating guide](docs/OPERATING-GUIDE.md) for baseline handling and restore practices.
