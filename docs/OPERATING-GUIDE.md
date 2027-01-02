# Operating guide

## Choose the right baseline

Make the manifest from a known-good, complete copy in a quiet directory. Do not use a suspected damaged directory to build the baseline just before verifying it. Write the manifest outside the directory it describes so it cannot count as either an input file or an unexpected file.

Store the manifest separately from the backup. SHA-256 detects mismatches against a trusted baseline; it does not authenticate who wrote the baseline or prove that a file was safe to begin with. If an attacker can replace both the files and the manifest, compare against a protected copy, such as a separately controlled immutable snapshot.

## Write a manifest without risking the previous one

1. Choose an existing directory outside the backup tree. Explicit URL, UNC/device, drive-relative and parent-component paths are rejected; use a trusted local filesystem. Mapped drives and mount aliases cannot be reliably identified by lexical validation. Prefer a local filesystem that supports hard links, such as NTFS.
2. Run `create ROOT --output NEW.json`. The program writes a temporary file beside the destination and publishes a complete manifest without overwriting anything. Check exit code **0** before using the file.
3. Confirm a verification run can read the manifest before marking it as trusted. Keep the previous manifest for comparison.
4. If an operator explicitly intends to replace an existing baseline, use `--replace` only after collecting and validating the new source. A failed scan or temporary write does not replace the baseline. Do not use this option merely to work around missing hard-link support.

Use a directory you control. The publication step does not guarantee durability after power loss, and access checks do not make a directory safe from untrusted concurrent writers. If cleanup of a temporary output fails, inspect the output directory and remove the leftover file only after confirming the job has ended.

## Verify a restore

1. Restore to a new directory rather than overwriting the only copy.
2. Wait for the restore and any sync jobs to finish.
3. Compare the restored directory against the known-good manifest.
4. Inspect the reported missing, added and changed paths. Recover missing or mismatched content from another trusted source, then verify again. The tool never repairs or deletes files.
5. Open important files and exercise an application-level restore. Byte equality is not a functional recovery test.

## What a clean result means

A clean result means the eligible regular files matched the manifest at check time. It does not validate filesystem ACLs, ownership, timestamps, storage health, application consistency or retention compliance. After reading the content, the tool rechecks observed metadata for each file, directory and root, up to the existing entry limit, without rereading file bytes. A detected late change makes the result incomplete (exit 2). Stop backup/sync jobs and rerun; on filesystems with coarse or unreliable metadata or where a consistent view is essential, verify a stable filesystem snapshot instead. This check is not atomic, and changes after final checks or undetectable metadata-preserving mutations may be missed. Do not use the utility on a directory that an untrusted process can mutate during the scan. Check only trees you own or have explicit permission to examine. Treat reports as internal: path names can reveal sensitive project information even when file contents are never printed.

## Separate a difference from an incomplete check

A content difference is evidence to investigate, not necessarily corruption: a restore process may intentionally add a report or regenerate metadata. An unreadable file, invalid manifest or rejected path is not a clean result. Fix access or stop the writer and rerun; don't silence a failure by refreshing the trusted baseline.

## Commands and output

From the repository root, use Python 3.11 or newer. There is no install step or dependency download beyond obtaining the source.

```sh
python3 backup_integrity.py create examples/synthetic-backup --output baseline.json
python3 backup_integrity.py verify examples/synthetic-backup baseline.json --format json
python3 -m unittest discover -s tests -v
```

```powershell
py -3 .\backup_integrity.py create .\examples\synthetic-backup --output baseline.json
if ($LASTEXITCODE -ne 0) { throw 'Manifest creation failed' }
py -3 .\backup_integrity.py verify .\examples\synthetic-backup baseline.json --format json
py -3 -m unittest discover -s tests -v
```

`verify` defaults to text and accepts `--format json`. Exit **0** means manifest created or restore matched; **1** means a completed comparison found differences; **2** means failed arguments or incomplete verification. Complete JSON reports provide sorted relative paths under `missing`, `unexpected`, `changed`, and `type_changed`. With `--summary-only`, JSON omits `changes` and text lists counts, not file paths. Summary mode does not change comparisons or exit codes. Use the full report internally when diagnosing a difference. Keep the trusted manifest and any generated reports outside the backup tree. The stdout mode stays available for integrations, but shell redirection can truncate an existing path before the verifier starts.

The verifier supports 100,000 entries, 16 GiB of eligible file content, 64 MiB of manifest input and 64 path components. Symlinks, hard links, Windows reparse points and special files are not supported.

Malformed manifests are rejected before scanning the restore. The JSON scanner ignores quoted brackets and rejects more than three levels of nesting before decoding; number tokens must be bounded integers and duplicate keys are not allowed.


## Compare historical baselines

If only the saved inventories are available, run `compare-manifests baseline.json candidate.json --format json` (optionally `--summary-only`). Keep both manifests protected and compare versions produced from equivalent backup scope. This runs schema/path validation on both manifests and reports recorded drift; it never opens a backup directory. This cannot replace a verification of actual restored bytes. See the [main guide](../README.md#compare-saved-manifests) for commands and output details.


## Pin a manifest's exact file bytes

At baseline creation time, run `inspect-manifest baseline.json --format json` and save `manifest_sha256` in a separate protected record you control. The command validates the v1 file, omits paths and lists recorded counts and byte totals. No backup tree is opened. To verify a later restore, pass the independently retained 64-character hexadecimal digest after `verify ROOT baseline.json --manifest-sha256`. `inspect-manifest` accepts the same optional pin. For historical comparisons, pass the appropriate stored pins with `--baseline-sha256` and `--candidate-sha256`, independently. Do not substitute a fresh digest from a potentially damaged file.

A mismatch or invalid pin is incomplete (exit 2), not backup drift; reformatting JSON, newline conversion or changing encoding also changes the fingerprint. The tool checks the exact same bounded bytes that it decodes, preserving the existing traversal, input validation and limits. A successful inspect means only that the manifest conforms to the schema (and matches a supplied pin, if any). It never proves the current tree still matches. Protect digest records and reports and carry out actual restore verification. For examples covering both Linux and Windows, see [Pin trusted manifest bytes](../README.md#pin-trusted-manifest-bytes).


## Investigate changed restore locations

Use `verify ROOT baseline.json --content-matches` after a complete comparison to identify unique identical-content hints between missing and unexpected nonempty files. The same option works with `compare-manifests baseline.json candidate.json`, using only the recorded size and SHA-256 in the validated inventories. Each matching content identity must occur only once across each entire inventory; ambiguous duplicate-content groups are counted rather than enumerated. No directories or empty files are paired. Detailed reports include paths and byte size; add `--summary-only` to omit every path. No hashes are disclosed. Review the remaining totals before sharing them.

A hint can help locate content that may have been copied to another path, but does not prove a move or imply that a restore is correct. Keep the trusted manifest unchanged, investigate the reported paths manually, and run verification again after any authorized remediation. This feature cannot turn a difference into a match. See [Locate identical content](../README.md#locate-identical-content) for command examples and output fields.


## Measure the logical byte impact of drift

Run `verify ROOT baseline.json --byte-impact --summary-only --format json` after preparing a quiet restore. The additional report contains all-file expected and candidate logical sizes, the signed candidate-minus-expected delta, affected file-byte totals, and expected/actual byte counts for each difference category. `compare-manifests` accepts the same flag and reports recorded values only; it does not open either backup tree. The feature composes with digest pins and content hints using the existing inventories and needs no extra file reads.

Directories and absent entries contribute zero bytes; their descendants are counted only at their own file paths. A same-size content change can have nonzero affected totals with zero net delta, and directory-only drift can have zero affected bytes. Do not use totals alone to infer a good restore: exit 1 still means differences and exit 2 still means incomplete; no partial impact metrics are emitted. These logical sizes are not physical storage, transfer estimates, guaranteed recoverable data or a risk/repair score. `--summary-only` removes paths; even path-free totals may be sensitive. See [Measure byte impact](../README.md#measure-byte-impact) for field definitions and examples.


## Diagnose portable path spelling drift

When restoring across filesystems, case or Unicode spelling can change while a file's bytes remain the same. Run `verify ROOT baseline.json --portable-path-hints --format json` (or `compare-manifests baseline.json candidate.json --portable-path-hints`) to pair missing and unexpected paths sharing the existing portable normalized key. The exact-path result remains unchanged. A hint is classified as `same_record` (equal record, including directory-only rows), `different_file` (both files with different recorded metadata/content digest), or `different_kind` (file versus directory). Inspect nested paths separately; equal directory rows do not establish equal descendants. A normalized-key hint is not an OS-equivalence guarantee or proof of a rename. No files are opened beyond the original validation or inventory and nothing is changed.

Use `--summary-only` to omit paths; no normalized keys or digests are printed. The flag can be combined with `--content-matches`, `--byte-impact` and digest pins, but none turns differences into a match. Incomplete or colliding input still exits 2, with no partial hints. In a manifest-only comparison, treat the result as historical metadata rather than a verification of actual bytes. See [Diagnose path spelling drift](../README.md#diagnose-path-spelling-drift) for command examples and output fields.


## Prioritize affected path groups

Use `verify ROOT baseline.json --subtree-impact --format json` or `compare-manifests baseline.json candidate.json --subtree-impact` to group exact differing paths by their first relative component. Each path participates once; directory rows add no bytes, and affected descendants contribute their own recorded file bytes. Root-level files appear as their own groups. The top ten groups are ranked by affected expected logical bytes, candidate bytes, then count and exact prefix. Use `--subtree-limit N` (1–100) to change the auxiliary list length. All aggregate totals include unlisted groups; the normal detailed comparison is not truncated. No extra tree traversal or file reads are performed.

Use `--summary-only` to remove names from all reports, including the ranked list. Even totals may disclose sensitive backup information. These are logical affected file bytes, not storage allocation, repair cost, data recoverability or severity; exact differences still exit 1 and incomplete checks still exit 2 without partial impact. Case-variant paths are separate groups; consult portable hints separately. See [Prioritize affected path groups](../README.md#prioritize-affected-path-groups) for examples and output fields.


## Measure exact-match coverage

Run `verify ROOT baseline.json --match-coverage --summary-only --format json` or `compare-manifests baseline.json candidate.json --match-coverage` to report expected and candidate denominators separately. Each side has total, matched and unmatched counts for entries, files, directories and logical file bytes. A file counts as matched only with equal exact path, kind, size and SHA-256, including zero-byte files; directory equality considers the row, not any descendants. For empty inventories expect zero counts. `--summary-only` hides paths from the rest of the comparison; the coverage report itself never prints paths or digests. It reads no extra files and changes nothing.

Keep exit 0/1/2 as the authoritative outcome; high or zero-byte coverage figures are not evidence of application consistency or recoverability. No partial metrics appear when a comparison is incomplete. Manifest-only reports describe the saved records, not a current filesystem. See [Measure exact-match coverage](../README.md#measure-exact-match-coverage) for Windows/Linux examples and definitions.


## Profile changed file size transitions

Run `verify ROOT baseline.json --file-change-profile --summary-only --format json` or `compare-manifests baseline.json candidate.json --file-change-profile` to distinguish same-size mismatches, files that became empty or nonempty, and nonempty files that became smaller or larger. These five mutually exclusive groups cover only same-path changed regular files; missing, unexpected and type-changed entries remain in their primary categories. Each transition reports file count and expected/candidate logical bytes, using validated records only. The profile does not add any reads or disclose names/digests. Use `--summary-only` to remove ordinary path listings, and keep totals private when they are sensitive.

A file becoming empty can be intentional, and a changed size cannot identify a cause from metadata alone. Keep the standard exit status authoritative; incomplete checks emit no partial profile, and other primary differences still yield exit 1 even if the changed-file profile is empty. Historical comparisons do not inspect current data. See [Profile changed file size transitions](../README.md#profile-changed-file-size-transitions) for command examples for Windows and Linux and field definitions.

### Path-independent content overlap
Use `--content-coverage` on either comparison command to measure file occurrence overlap irrespective of paths, comparing validated size/digest pairs and respecting duplicate multiplicity. Counts and logical bytes only; no path or digest disclosure in this metric. Use `--summary-only` to suppress standard path listings. Exact-path findings/exit status are unchanged, so overlap alone cannot establish that a restore is complete or usable.

### Whole recorded directory coverage

Use `--directory-coverage` with either comparison command, optionally `--summary-only --format json`. For every recorded directory, intact means that the path and kind match and all recorded descendant entries match exactly in both directions; unexpected descendants make their shared ancestors affected. Missing and type-replaced directories themselves are affected too. This metric has no path or digest output, performs no extra reads, excludes the implicit root and leaves the existing exact-path verdict unchanged. It counts nested directories separately. It cannot certify a usable restore or detect unrecorded information.


### Directory change profile

1. Complete a live restore check or compare two known-good saved manifests using `--directory-change-profile --summary-only --format json`.
2. Check the ordinary exit code first (0 match, 1 drift, 2 incomplete). If incomplete, resolve the input or stability problem before interpreting any profile.
3. Compare expected and actual `absent_on_other_side` counts for missing/unexpected recorded directories and `different_kind_at_path` for directories replaced by files.
4. Treat `descendant_only` as recorded descendant differences, not an absent directory. Check `intact` against the whole-directory coverage metric if enabled. Together the four categories reconcile exactly to each side's directory total.
5. Use the standard comparison locally to investigate specific paths, then rerun against the same independently protected baseline. Nested directories are separate units, and these counts cannot certify a functional restore.

The profile performs no additional reads, contains no paths/digests and preserves the existing exact-path verdict. See [Classify directory drift](../README.md#classify-directory-drift) for commands and each field definition.
