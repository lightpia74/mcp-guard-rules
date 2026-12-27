# Changelog

## 1.0.0 — 2026-12-27

First public release.

- 22-rule catalog (`rules/mcp-guard-rules.v1.json`) with JSON Schema (`rules/mcp-guard-rules.schema.json`).
- JSON Schema for a 3-tier tool-approval policy (`schemas/approval-policy.schema.json`).
- `mcp_guard_check.py` — zero-dependency Python scanner: score, grade, masked findings, `--json`, `--policy-out`, `--fail-on` CI gate.
- Bundled presets `risky` (20 · F · 27 findings), `hardened` (100 · A · 0 findings), `ecom` (84 · B · 2 findings).
- 22 unit tests.
