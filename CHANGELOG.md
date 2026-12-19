# Changelog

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
