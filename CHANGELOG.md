# Changelog

## 0.15.0 · 2027-01-02

- Refuse explicit network/URI-style, device, drive-relative and parent-component input/output paths before filesystem access; reject Windows alternate-stream syntax and suppress raw argument echo on invalid CLI syntax. Clarify the local-only lexical guard's limitations with mapped or mounted storage.
- Add opt-in directory change profiles for live and historical comparisons that partition each side's recorded directories by absent path, different kind, descendant-only drift and intact subtree, without further reads or path/digest disclosures.
- Preserve v1 manifest schema, default report shape, exact-path findings and exit status. Add ten synthetic regression tests for early path refusal, privacy, completeness, partition reconciliation and scaling.

## 0.14.0 · 2027-01-01
- Add opt-in aggregate whole-directory coverage for exact recorded subtrees, with both inventory denominators and no new reads or names/digests emitted. Preserve primary comparison and exit status.

## 0.13.0 · 2026-12-31

- Add opt-in multiset content coverage across different paths with exact duplicate occurrence handling, file/byte counts and no added reads or identifying data.
- Preserve ordinary exact-path verification, schema and exit statuses. Add three synthetic regression tests for multiplicity, rename, privacy, default and incomplete input.

## 0.12.0 · 2026-12-30

- Add opt-in `--file-change-profile` to live and historical comparisons to partition same-path changed files into five mutually exclusive recorded size transitions, with file counts and expected/actual logical bytes.
- Preserve exact-path categories, default output, manifest schema and exit statuses. No extra reads, path/digest disclosure, inferred causes or partial metrics; compatible with summary-only, trusted pins and byte impact.
- Add six synthetic tests for complete transition coverage, matching/default behavior, nonchanged drift, pinned historical privacy, incomplete input and full-count scaling.

## 0.11.0 · 2026-12-29

- Add opt-in `--match-coverage` to both comparison commands, reporting separate expected and actual inventory totals, exact matches and unmatched entries, files, directories and logical file bytes.
- Preserve existing schema, default output and exit status; no added reads, paths, digests, percentage guesses or incomplete metrics. Works with summary-only, digest pins and byte-impact.
- Add six synthetic regression tests for mixed-kind drift, empty inventories, asymmetric zero-byte denominators, pinned historical privacy, incomplete input and exact-path/digest identity.

## 0.10.0 · 2026-12-28

- Add optional `--subtree-impact` on restore and historical manifest comparisons to group exact path differences by first relative component and rank affected logical bytes and entry counts.
- Bound the auxiliary detail list with `--subtree-limit` (1–100, default 10) while preserving full comparison and all-group totals. Summary mode hides all prefixes; no additional reads, traversal, remediation, schema or exit-code changes.
- Add nine synthetic regression tests for nested type transitions, root entries, ranking/limits, privacy/flag composition, pinned historical comparisons, zero-byte and incomplete checks, argument validation and bounded totals.

## 0.9.0 · 2026-12-27

- Add optional `--portable-path-hints` to diagnose case-fold and Unicode-normalization-equivalent missing/unexpected paths in verified restores and historical inventories.
- Classify equal recorded rows, differing file records and differing entry kinds without new reads or changing exact-path comparisons. Preserve v1, exit codes, default output, summary privacy and fail-closed incomplete behavior.
- Add nine synthetic regressions for case-only and nested moves, Unicode historical comparisons, classification, unrelated content, summary composition, incomplete/colliding inputs and bounded deterministic pairing.

## 0.8.0 · 2026-12-26

- Add optional `--byte-impact` on restore and historical manifest comparisons, reporting logical file-byte totals, signed net delta, affected bytes and per-category expected/actual sizes.
- Count each differing path once, including descendants of type-changed directories, without extra file reads. Preserve path-free summary mode, existing defaults, v1 schema and exit codes; do not emit partial impact on incomplete checks.
- Add eight synthetic regressions for mixed and nested changes, clean and zero-byte drift, signed totals, privacy, flag composition, historical pins, incomplete checks and bounded integers.

## 0.7.0 · 2026-12-25

- Add optional `--content-matches` to locate unique identical-content hints between missing and unexpected nonempty files in a complete restore or historical manifest comparison.
- Require one occurrence per entire inventory and count ambiguous duplicate-content groups without enumerating candidate combinations. Preserve path-free summary mode, report defaults, exit codes and manifest v1 compatibility.
- Add seven synthetic regression tests for unique/ambiguous content, historical pins, privacy, empty files and incomplete checks. No extra file reads or remediation.

## 0.6.0 · 2026-12-24

- Add a bounded final metadata-stability pass over the inventoried files, directories and root to detect changes after earlier entries were read.
- Return incomplete (exit 2) rather than publishing a stale manifest or presenting a partial comparison when a late change is detected.
- Keep the v1 schema, read-only historical commands, privacy and existing limits. Add four deterministic synthetic regression tests; this is not an atomic snapshot.
- Add a least-permission Linux/Windows CI matrix for Python 3.11 and 3.13 using synthetic fixtures only.

## 0.5.0 · 2026-12-23

- Add read-only `inspect-manifest` to validate a saved inventory and report exact-byte SHA-256 and path-free counts.
- Add optional independently retained digest pins to inspection, verification, and historical comparisons. Fail closed (exit 2) on mismatch or invalid pin before backup inventory.
- Preserve the v1 format, unpinned behavior, diff output and safe input restrictions. Add seven regression tests.

## 0.4.0 · 2026-12-22

- Add read-only `compare-manifests` for historical inventory drift without mounting a backup.
- Preserve report formats, validation, v1 manifest schema and exit codes; support path-free summary output.
- Add four CLI regression tests, including missing and invalid manifest inputs.

## 0.3.0 · 2026-12-21

- Add counts-only verification with `--summary-only` in text and JSON while preserving default output and exit codes.
- Reject excessive JSON nesting before decoding, and reject non-integer or oversized number tokens.
- Keep v1 manifests compatible and add regression coverage for malformed input and path-free reports.

## 0.2.0 · 2026-12-19

- Add direct file output via `create --output`, with no overwrite by default and explicit `--replace`.
- Publish only after successful inventory and temporary-file flush; preserve earlier manifests on failures before publication.
- Reject linked output paths and output inside the scanned tree; keep stdout mode and the v1 manifest format compatible.
- Add `--version` plus CLI regressions for destination safety, write failures and competing writers.

## 0.1.0 · 2026-12-18

- Create deterministic SHA-256 manifests and compare restored copies.
- Report missing, unexpected, changed and type-changed entries in text or JSON.
- Reject unsupported paths and links and distinguish incomplete scans from drift.
- Include a documented synthetic fixture and run with Python's standard library only.
