# Ayamil Defense · Backup Integrity Verifier

> Make a trusted inventory once. Verify that a later backup or restore still contains the same bytes.

![Python 3.11+](https://img.shields.io/badge/Python-3.11%2B-0552DF)
![Runtime dependencies](https://img.shields.io/badge/runtime%20dependencies-none-17191F)
![Operation](https://img.shields.io/badge/operation-local%20%26%20offline-0F3CB0)

[Quick start](#quick-start) · [Safe manifest output](#safe-manifest-output) · [Reports and exit codes](#reports-and-exit-codes) · [Compare saved manifests](#compare-saved-manifests) · [Pin trusted manifest bytes](#pin-trusted-manifest-bytes) · [Locate identical content](#locate-identical-content) · [Diagnose path spelling drift](#diagnose-path-spelling-drift) · [Measure byte impact](#measure-byte-impact) · [Prioritize affected path groups](#prioritize-affected-path-groups) · [Measure exact-match coverage](#measure-exact-match-coverage) · [Profile changed file size transitions](#profile-changed-file-size-transitions) · [Measure path-independent content coverage](#measure-path-independent-content-coverage) · [Measure whole-directory coverage](#measure-whole-directory-coverage) · [Classify directory drift](#classify-directory-drift) · [Scope and limits](#scope-and-limits) · [Operating guide](docs/OPERATING-GUIDE.md) · [Tests](#run-the-tests)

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
python3 backup_integrity.py create examples/synthetic-backup --output baseline.json
python3 backup_integrity.py verify examples/synthetic-backup baseline.json
python3 backup_integrity.py verify examples/synthetic-backup baseline.json --format json
```

### Windows PowerShell

```powershell
git clone https://github.com/ayamil-defense/backup-integrity-verifier.git
Set-Location backup-integrity-verifier
py -3 .\backup_integrity.py create .\examples\synthetic-backup --output baseline.json
if ($LASTEXITCODE -ne 0) { throw 'Manifest creation failed' }
py -3 .\backup_integrity.py verify .\examples\synthetic-backup baseline.json --format json
$LASTEXITCODE
```

The bundled fixture is synthetic. Substitute the path to a known-good backup, then give `verify` the path to the restored copy. A successful `create --output` is silent; the new file is the result.

## Safe manifest output

| Mode | Existing destination | When to use it |
|---|---|---|
| `create ROOT -o NEW.json` | Refuses to overwrite; exit 2. | Default for creating a new trusted baseline. |
| `create ROOT -o BASELINE.json --replace` | Replaces an ordinary file only after a complete scan and write. | Use only after independently confirming a new baseline is intended. |
| `create ROOT` | No output path managed by the tool. | Legacy stdout mode for integrations. Never redirect it into your only trusted manifest. |

Direct output writes UTF-8-compatible JSON to a temporary sibling file and publishes it only after the data has been flushed. It works without PowerShell redirection, which can write UTF-16 on some Windows versions. The output directory must already exist and be outside the backup tree. Linked targets and linked output ancestors are rejected.

No-overwrite mode requires a filesystem that supports hard links, such as NTFS and many local Linux filesystems. If it fails, use a new destination on a suitable volume rather than enabling replacement just to bypass the error. Publication does not guarantee survival after power loss, and neither mode is designed for an output directory writable by an untrusted process. The manifest schema is unchanged, and prior v1 manifests remain readable. Run `python3 backup_integrity.py --version` (or `py -3 .\backup_integrity.py --version` on Windows) to check the installed version.

## Reports and exit codes

| Code | What it means | What to do |
|:---:|---|---|
| **0** | Created or inspected a valid manifest, or all eligible restore entries matched. | Keep the baseline protected; do an application-level restore test as well. |
| **1** | Verification finished and found differences. | Review each path and explain or repair the drift. |
| **2** | Verification was incomplete, or arguments/input were invalid. | Do not treat this as a clean comparison. Fix the cause and rerun. |

Text reports begin with `MATCH` or `DIFFERENT`. JSON reports have `status` of `match`, `different`, or `incomplete`. Complete reports include expected/actual entry counts, per-category counts, and sorted relative paths under `changes`. An incomplete report has a reason instead of partial diff counts.

| Difference | Definition |
|---|---|
| `missing` | In the manifest but absent from the restored tree. |
| `unexpected` | Found in the tree but absent from the manifest. |
| `changed` | Same path and file kind, with a different byte count or digest. |
| `type_changed` | A directory became a file, or the reverse. |

Manifests use the UTF-8 JSON schema `ayamil.backup-integrity/v1` with file rows containing `kind`, `size`, and `sha256`, or directory rows containing `kind` alone. The loader checks JSON nesting before decoding (at most three object levels, including the root) and rejects duplicate keys, non-integer number tokens and oversized integer tokens. The v1 format is unchanged. Manifest paths are validated as portable relative names and never used to traverse the filesystem.

## Share totals without filenames

For a status report that omits backup paths, run:

```sh
python3 backup_integrity.py verify examples/synthetic-backup baseline.json --format json --summary-only
```

On Windows, use `py -3 .\backup_integrity.py` with the same arguments. Summary mode keeps the same exit codes and compares the same files. It retains category totals and expected/actual entry counts; JSON omits the `changes` field, and text prints counts rather than paths. Remove the flag for a private troubleshooting report. Counts and exit status may still be sensitive; review before sharing.

## Compare saved manifests

To inspect historical inventory drift when neither original backup is mounted, compare two previously created manifests with the same validated v1 schema:

```sh
python3 backup_integrity.py compare-manifests baseline.json candidate.json --format json
python3 backup_integrity.py compare-manifests baseline.json candidate.json --summary-only
```

```powershell
py -3 .\backup_integrity.py compare-manifests baseline.json candidate.json --format json --summary-only
$LASTEXITCODE
```

The first manifest is the reference; the second is the candidate. The same four diff categories, report formats and exit codes apply. Both inputs are read-only and schema/path validated. Optional `--baseline-sha256` and `--candidate-sha256` pins independently check the exact bytes of each manifest. Invalid or unavailable input gives exit 2, never a partial match. The command compares recorded metadata, not actual current files. A match does not prove either backup still exists or has integrity; use `verify` against the actual restore before trusting it.

## Locate identical content

A restore may contain a file's original bytes under a different location. With `--content-matches`, the verifier adds optional evidence to help investigate missing and unexpected files:

```sh
python3 backup_integrity.py verify RESTORE baseline.json --content-matches --format json
python3 backup_integrity.py compare-manifests baseline.json candidate.json --content-matches --summary-only
```

```powershell
py -3 .\backup_integrity.py verify RESTORE baseline.json --content-matches --format json
$LASTEXITCODE
py -3 .\backup_integrity.py compare-manifests baseline.json candidate.json --content-matches --summary-only
```

A hint is reported only for a **nonempty regular file** that is missing from the candidate and an unexpected file with identical recorded SHA-256 and byte size. The content identity must occur exactly once in each entire inventory. If both missing and unexpected paths share an identity but either inventory contains multiple copies, the identity is counted as an ambiguous group, not expanded into possible path pairs. Empty files and directories are excluded. No extra content reads are needed.

With the flag, JSON adds a `content_matches` object containing `unique_pairs`, `paired_bytes`, and `ambiguous_content_groups`. Detailed mode also includes sorted `pairs` rows with `missing_path`, `unexpected_path`, and `bytes`. The text report prints equivalent totals and candidate path mappings. `--summary-only` removes all paths, including the pairs, and no content hashes are printed. Without the flag, existing reports remain unchanged.

> An identical-content hint is **not proof of a rename, provenance, or a valid restore**. It may be a copied file or coincidental duplicate content. Missing and unexpected paths remain differences (exit 1), even when every missing file has an identical-content hint. The verifier does not move, repair or restore anything. Review privately and verify the expected path after any authorized recovery.

## Diagnose path spelling drift

After restoring to a different operating system or filesystem, a path can differ by letter case or Unicode encoding even when its contents are unchanged. Add `--portable-path-hints` to investigate these differences without changing exact-path verification:

```sh
python3 backup_integrity.py verify RESTORE baseline.json --portable-path-hints --format json
python3 backup_integrity.py compare-manifests baseline.json candidate.json --portable-path-hints --summary-only
```

```powershell
py -3 .\backup_integrity.py verify RESTORE baseline.json --portable-path-hints --format json
$LASTEXITCODE
py -3 .\backup_integrity.py compare-manifests baseline.json candidate.json --portable-path-hints --summary-only
```

This option compares the existing portable path key (NFC normalization, Unicode case folding, then NFC again) of missing and unexpected **relative paths** only. The validated inventories already prohibit collisions within either tree, so each equivalent key can produce at most one hint. Exact matching is still case- and spelling-sensitive. A parent-directory spelling change can result in separate hints for its directory and descendants.

The JSON report adds a `portable_path_hints` object with `total_pairs`, a `counts` object and, in detailed mode only, sorted `pairs` rows containing `missing_path`, `unexpected_path` and `comparison`. Text reports provide equivalent counts and mappings. Each hint has one of three classifications:

| Comparison | Definition |
|---|---|
| `same_record` | Both recorded rows are equal: either both are directories, or both file records have equal size and SHA-256. Equal directory rows do **not** certify subtree contents. |
| `different_file` | The equivalent paths are both files but their recorded sizes or SHA-256 differ. |
| `different_kind` | One row is a directory and the other a file. |

The hint is not proof that the underlying OS treats these paths as equivalent, that a rename occurred, or that the backup is correct. Unicode case folding can equate multiple spellings, some of which need not be interchangeable on every filesystem. Missing and unexpected entries remain differences (**exit 1**), and incomplete or invalid input remains exit 2 without partial hints. The tool neither changes paths nor opens any new file to calculate the hints. Historical comparisons use only validated manifest rows.

Add `--summary-only` for a path-free report. The feature never prints normalized keys or digests, and its summary omits both path fields. Counts may still be sensitive. Combine independently with `--content-matches`, `--byte-impact` and trusted manifest pins; these are different diagnostic views, and none changes the comparison or the v1 schema. Without the flag, the report remains unchanged.

## Measure byte impact

Counts alone can hide the difference between a missing note and a large missing archive. Add `--byte-impact` to a completed restore or historical manifest comparison to report logical file-byte totals:

```sh
python3 backup_integrity.py verify RESTORE baseline.json --format json --summary-only --byte-impact
python3 backup_integrity.py compare-manifests baseline.json candidate.json --byte-impact
```

```powershell
py -3 .\backup_integrity.py verify RESTORE baseline.json --format json --summary-only --byte-impact
$LASTEXITCODE
py -3 .\backup_integrity.py compare-manifests baseline.json candidate.json --byte-impact
```

JSON adds a `byte_impact` object. Text emits equivalent fields with a `byte_impact_` prefix. Both keep the primary comparison and existing exit codes.

| Field | Meaning |
|---|---|
| `expected_file_bytes` | Total logical bytes of all regular files in the trusted inventory. |
| `actual_file_bytes` | Total logical bytes of all regular files in the candidate inventory. |
| `net_file_bytes` | Candidate minus expected bytes; signed, so a negative value means the candidate contains fewer recorded file bytes. |
| `affected_expected_file_bytes` | Expected logical bytes at paths in any of the four difference categories. |
| `affected_actual_file_bytes` | Candidate logical bytes at paths in any of the four difference categories. |
| `by_category` | For each of `missing`, `unexpected`, `changed`, and `type_changed`, the expected and actual logical file-byte totals at those paths. |

Absent paths, directories and empty files contribute zero bytes; descendant files under a missing, added or type-changed directory are each counted at their own paths, without double-counting. A same-size content change still counts as affected; directory-only drift may have zero byte impact and still exits 1. The new fields never contain paths or hashes, but **use `--summary-only`** to also remove paths from the primary report. Totals can reveal sensitive backup sizes; review before sharing. The flag composes with `--content-matches` and digest pins without changing their behavior. It is absent by default and no byte-impact metrics are emitted on an incomplete check (exit 2).

These are recorded logical file sizes, not allocated disk space, transfer volume, recoverable bytes, severity scores or a promise of repair cost. A zero net delta does not imply a match. The tool does not reread files, access another backup tree, repair anything or change the v1 schema to obtain these totals. For a historical comparison, totals describe the two validated manifests, not a current filesystem.

## Prioritize affected path groups

A large restore report can contain many nested differences. Add `--subtree-impact` to group the existing exact-path differences by their **first relative path component** and rank the groups by affected logical bytes:

```sh
python3 backup_integrity.py verify RESTORE baseline.json --subtree-impact --format json
python3 backup_integrity.py compare-manifests baseline.json candidate.json --subtree-impact --subtree-limit 5
python3 backup_integrity.py verify RESTORE baseline.json --subtree-impact --summary-only --format json
```

```powershell
py -3 .\backup_integrity.py verify RESTORE baseline.json --subtree-impact --format json
$LASTEXITCODE
py -3 .\backup_integrity.py compare-manifests baseline.json candidate.json --subtree-impact --subtree-limit 5
```

For example, `Archive` and `Archive/notes.txt` belong to the same exact prefix group; a root-level file is its own group. Case/Unicode spelling differences across inventories remain separate groups. Each differing path contributes once to a primary category; directories add zero logical bytes and their differing descendant files add their own respective bytes. Ranking uses affected expected logical bytes (largest first), then affected candidate bytes, then affected entry count, then exact prefix in sorted order. This is a navigation aid, not a severity, recovery-cost or storage-allocation ranking.

JSON adds `subtree_impact` with the following fields; text emits equivalent counts and optional group listings:

| Field | Meaning |
|---|---|
| `total_groups` | Number of affected first-component prefixes across the **complete** comparison. |
| `affected_entries` | Total number of primary differing paths (all groups). |
| `affected_expected_file_bytes` / `affected_actual_file_bytes` | Logical bytes recorded at all differing expected/candidate file paths. |
| `listed_groups` / `unlisted_groups` | Number of prefixes included in the optional ranked group list and omitted from it. |
| `groups` | Detailed ranked rows with exact `path_prefix`, counts per primary category, `affected_entries` and affected expected/actual logical file bytes. Includes at most ten by default, or one to 100 with `--subtree-limit N`. |

The limit only bounds the **auxiliary group list**; the original detailed comparison remains complete, including its paths. All aggregate totals include unlisted groups. Add `--summary-only` to omit both the primary paths and group list (and optional hint paths); `listed_groups` becomes zero and `unlisted_groups` equals `total_groups`. Even path-free counts and sizes may be sensitive. This flag does not open new files or use group names as filesystem traversal, and output contains no digests. `--subtree-limit` requires `--subtree-impact` and accepts integer 1–100; invalid configuration returns exit 2 before reading either inventory. No partial group report is emitted on incomplete input. The feature works alongside the other optional reports and trusted manifest pins; it does not alter the v1 schema, default behavior or exit status. Historical comparisons describe recorded inventories only.

## Measure exact-match coverage

Use `--match-coverage` to measure how much of each complete inventory has an exactly equal record at the same relative path. A candidate may retain every expected record but contain additional entries, or lose part of the baseline without adding anything. Separate denominators expose both situations without replacing the full comparison.

```sh
python3 backup_integrity.py verify RESTORE baseline.json --match-coverage --summary-only --format json
python3 backup_integrity.py compare-manifests baseline.json candidate.json --match-coverage --byte-impact
```

```powershell
py -3 .\backup_integrity.py verify RESTORE baseline.json --match-coverage --summary-only --format json
$LASTEXITCODE
py -3 .\backup_integrity.py compare-manifests baseline.json candidate.json --match-coverage --byte-impact
```

JSON adds `match_coverage` with `expected` (baseline) and `actual` (candidate) objects. Each has three groups:

| Group | Meaning |
|---|---|
| `total` | All validated records on that side. |
| `matched` | Equal records at the exact same relative path in both inventories. |
| `unmatched` | Total minus matched for that side. |

Every group contains `entries`, `files`, `directories` and `file_bytes` (recorded logical regular-file bytes). A file must have the same path, kind, size and SHA-256, including empty files; renamed or case/Unicode-equivalent names are not exact matches. A directory only matches by path and kind; its descendants are assessed individually. For example, if two of three baseline files match but the candidate also contains a new file, the matching file count is two on both sides and the total file count may differ. An empty inventory produces zero counts, not a perfect coverage percentage. Text emits equivalent labeled counts.

This aggregate report adds no paths, digests or file reads. Use `--summary-only` to suppress paths from the ordinary comparison and other optional reports. Totals may still be sensitive. It composes with trusted manifest pins and other optional reports. Historical comparisons only describe recorded inventories, not current files. The feature does not assert recoverability, repair cost, allocated storage, application consistency or directory-tree completeness; the standard exit codes remain authoritative. Incomplete input emits no partial coverage metrics.

## Profile changed file size transitions

A restore may have an exact-path file mismatch because the observed content is a different size, a previously nonempty file is now empty, or the size is unchanged but the recorded digest differs. Add `--file-change-profile` to classify the existing `changed` paths by their recorded sizes:

```sh
python3 backup_integrity.py verify RESTORE baseline.json --file-change-profile --summary-only --format json
python3 backup_integrity.py compare-manifests baseline.json candidate.json --file-change-profile --byte-impact
```

```powershell
py -3 .\backup_integrity.py verify RESTORE baseline.json --file-change-profile --summary-only --format json
$LASTEXITCODE
py -3 .\backup_integrity.py compare-manifests baseline.json candidate.json --file-change-profile --byte-impact
```

JSON adds `file_change_profile` with `changed_files` (the complete changed-path count) and `by_transition`. Every transition has `files`, `expected_file_bytes` and `actual_file_bytes`:

| Transition | Recorded size relationship |
|---|---|
| `same_size` | Same size but different file record (different SHA-256 for validated v1 rows). |
| `became_empty` | Nonzero baseline size, zero candidate size. |
| `became_nonempty` | Zero baseline size, nonzero candidate size. |
| `smaller` | Nonzero candidate size less than the nonzero baseline size. |
| `larger` | Nonzero candidate size greater than the nonzero baseline size. |

Each changed path contributes exactly once, so the five row counts sum to `changed_files`; byte totals correspond to the existing `byte_impact.by_category.changed` values. Missing paths, unexpected paths, file/directory type transitions and exact matches are excluded. Empty files can be legitimate. A smaller file is not proof of truncation and a larger one is not evidence of an appended payload. This is a recorded size-transition summary, not a finding about cause, safety, recoverability or repair. Text emits equivalent labeled counts.

No new file reads, traversal, names, digests, schema changes, remediation or status changes are introduced. Summary-only mode removes paths from the ordinary difference listing and other optional hints; the profile itself contains only counts and recorded logical bytes. These totals can still be sensitive. Manifest-only results describe historical records; incomplete checks emit no partial profile. A zero changed-file count does not override exit 1 caused by other difference categories.

## Pin trusted manifest bytes

Record a fingerprint when you create a **known-good** manifest. Inspecting a saved manifest requires no backup tree and does not print its entries or paths:

```sh
python3 backup_integrity.py inspect-manifest baseline.json --format json
# Set BASELINE_SHA to the independently retained 64-hex digest, not one from today's untrusted copy.
python3 backup_integrity.py verify examples/synthetic-backup baseline.json --manifest-sha256 "$BASELINE_SHA" --format json
python3 backup_integrity.py compare-manifests baseline.json candidate.json --baseline-sha256 "$BASELINE_SHA" --candidate-sha256 "$CANDIDATE_SHA"
```

```powershell
py -3 .\backup_integrity.py inspect-manifest baseline.json --format json
# Set $baselineSha to your independently retained 64-hex digest.
py -3 .\backup_integrity.py verify .\examples\synthetic-backup baseline.json --manifest-sha256 $baselineSha --format json
$LASTEXITCODE
```

`inspect-manifest` validates the complete v1 file and emits `status: valid`, `manifest_sha256`, `manifest_bytes`, `entries`, `files`, `directories` and `recorded_file_bytes`. The digest is SHA-256 over the exact file bytes, including whitespace, encoding and final newline. Store it in a separate protected record. A matching `--manifest-sha256` (also supported by `inspect-manifest`) confirms that the bytes match the one independently retained digest; malformed pins or mismatches return **2** with an incomplete result, before backup inventory. Uppercase hexadecimal input is accepted. The default behavior without a pin is unchanged.

> A fingerprint is not a signature, proof of secure origin, or proof that the current backup is healthy. Do not compute the trusted digest from a suspected or changed manifest immediately before the check. Even reformatting equivalent JSON changes its exact-byte fingerprint. Keep the digest and the count-only report internal if they may reveal sensitive information, and keep the independent record protected from the same failure or tampering that affects the backup.

## Measure path-independent content coverage

`--content-coverage` counts overlap of exact recorded file size/SHA-256 pairs regardless of path. Duplicate occurrences are counted as a multiset: if three baseline copies have identical bytes and only one copy exists in the candidate, only one occurrence is matched.

```sh
python3 backup_integrity.py verify RESTORE baseline.json --content-coverage --summary-only --format json
python3 backup_integrity.py compare-manifests baseline.json candidate.json --content-coverage --match-coverage
```

The report contains `matched`, `expected_only`, `actual_only`, `expected_total` and `actual_total`, each with file count and logical file bytes. It uses validated existing records and adds no reads, paths or hashes. Unlike `--match-coverage`, it does not require an exact path. Exact-path differences and exit codes remain authoritative: a misplaced file still means the restore differs; shared content is not proof of recoverability or a valid restore.

## Measure whole-directory coverage

`--directory-coverage` measures entire recorded directory subtrees whose own exact path/type and all descendants agree between the inventories. It is useful when individual file match rates conceal whether a directory has all its expected contents and no additions. Every missing, unexpected, changed or type-changed path affects the recorded ancestor directories on both sides. A matching empty directory is intact; the implicit root is not a separate directory record.

```sh
python3 backup_integrity.py verify RESTORE baseline.json --directory-coverage --summary-only --format json
python3 backup_integrity.py compare-manifests baseline.json candidate.json --directory-coverage
```

For PowerShell replace `python3` with `py -3`. The opt-in `directory_coverage` section reports expected and actual directory totals, intact and affected counts. Nested directories are distinct units, not disjoint byte totals. Names and digests are not emitted by the metric; use `--summary-only` to suppress routine path differences. No additional reads and no change to existing findings or exit status. These manifest-record counts are not a restore or completeness certification.

## Classify directory drift

Use `--directory-change-profile` when directory coverage identifies affected records but you need to distinguish missing directories, changed entry kinds and differences confined to descendants.

```sh
python3 backup_integrity.py verify RESTORE baseline.json --summary-only --directory-change-profile --format json
python3 backup_integrity.py compare-manifests baseline.json candidate.json --directory-change-profile
```

The opt-in `directory_change_profile` has separate expected and actual partitions:

| Field | Meaning |
| --- | --- |
| directories | All recorded directories on this side (excluding the implicit root). |
| absent_on_other_side | This exact directory path has no record on the opposite side. |
| different_kind_at_path | The exact path exists on the opposite side but is a regular file. |
| descendant_only | The directory itself exists on both sides, but some recorded descendant differs. |
| intact | The directory and its entire recorded subtree agree. |

The last four fields partition each side without overlap; their sum equals its directory total. Nested directories remain separate units. With `--directory-coverage`, affected equals the first three classification counts and intact is identical. This metric uses the completed exact-path comparison, does not make additional reads or disclose paths/digests, and leaves all primary findings and exit codes unchanged. Pair with `--summary-only` to hide ordinary path differences too. Incomplete checks produce no partial profile. The counts describe recorded changes, not the cause of drift or application-level restore health.

## Scope and limits

- Use only backups you own or are authorized to verify. Quiet the backup or restore first. After hashing and enumerating entries, the verifier rechecks the observed path metadata (type, link status, identity, size and timestamps) before it publishes a manifest or compares results. Earlier files or directories changed while later entries are read can therefore make the check incomplete (exit 2), without emitting a partial diff or replacing a previous manifest. This bounded pass does not rehash file contents, create an atomic snapshot, or defend against hostile writers or changes occurring after an entry's final check. Quiet the tree and use a filesystem snapshot when consistency is critical.
- All explicit command-line paths are validated before any filesystem reads: URL/URI-style paths, UNC or device-style paths, drive-relative paths and parent components are refused (as is Windows alternate-stream syntax). This lexical guard does not recognize mapped drives or mounted network shares; use only trusted local storage. Invalid command-line arguments are reported without echoing supplied paths.
- Linked and special entries are rejected, including symlinks, regular-file hard links, observed Windows reparse points, and different-device entries. This does not detect every same-device mount alias.
- Limits: 100,000 entries, 16 GiB total regular-file bytes, 64 MiB of manifest JSON and 64 path components. Names that collide under case folding or Unicode normalization are rejected.
- An attacker that can replace both the backup and its manifest can hide changes. A manifest is not a signature. Retain it independently and protect it from modification. File paths in reports can still be sensitive.
- The tool does not restore files, perform remediation, verify ACLs/timestamps/ownership, check application consistency, or find threats in file content.

## Run the tests

```sh
python3 -m unittest discover -s tests -v
python3 -m py_compile backup_integrity.py
```

On Windows use `py -3` in place of `python3`. The repository's [test workflow](.github/workflows/tests.yml) runs synthetic regressions and syntax/version checks on Linux and Windows with Python 3.11 and 3.13. See the [operating guide](docs/OPERATING-GUIDE.md) for baseline handling and restore practices.
