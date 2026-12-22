# Changelog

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
