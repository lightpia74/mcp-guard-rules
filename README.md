# mcp-guard-rules

**22 deterministic rules for auditing MCP server configurations** (claude_desktop_config.json, `.mcp.json`, cursor/mcp.json, tools/list output) — as a machine-readable rule catalog, JSON Schemas, and a zero-dependency command-line scanner that runs 100% locally.

- No install. No sign-up. No network calls — your config never leaves the machine.
- Same rules, same weights and same score as the browser tool: **[Run the full MCPGuard scanner in your browser →](https://ellootools.com/tools/mcp-guard/?utm_source=github)**
- Findings never print raw secrets: every matched value is masked (`sk-p••••••N8aU`).

```bash
python3 mcp_guard_check.py ~/.config/claude/claude_desktop_config.json
python3 mcp_guard_check.py .mcp.json --tools tools_list.json --json
python3 mcp_guard_check.py --preset risky
```

```
MCPGuard Lite 1.0.0 - MCP config scan
Source: preset:risky
Servers: 6  Tools: 4

Score: 20/100  Grade: F  (raw weight 484)
Findings: 27  -  critical 10 / high 14 / medium 3 / low 0
...
```

Requires Python 3.9+ (standard library only).

---

## What it checks

| Rule | Severity | Category | What it catches |
| --- | --- | --- | --- |
| `SEC-001` | critical | secrets | Hardcoded OpenAI API key |
| `SEC-002` | critical | secrets | Hardcoded Anthropic API key |
| `SEC-003` | critical | secrets | Hardcoded GitHub token |
| `SEC-004` | critical | secrets | Hardcoded AWS access key ID |
| `SEC-005` | critical | secrets | Hardcoded Slack token |
| `SEC-006` | critical | secrets | Hardcoded Polar access token |
| `SEC-007` | critical | secrets | Literal Bearer / JWT token in header or URL |
| `SEC-008` | high | secrets | Plaintext secret value in environment variable |
| `SUP-001` | high | supply | Unpinned npx/uvx package |
| `SUP-002` | medium | supply | Unpinned Docker image tag |
| `EXEC-001` | high | exec | Server launched through a shell interpreter |
| `EXEC-002` | critical | exec | Remote script piped to shell or inline eval |
| `PERM-001` | high | perm | Wildcard filesystem or allow-all flag |
| `PERM-002` | high | perm | Exposed bind address or disabled TLS verification |
| `PERM-003` | medium | perm | Wildcard tool exposure flag |
| `NET-001` | high | net | Unencrypted HTTP endpoint (non-localhost) |
| `INJ-001` | high | inject | Prompt-injection wording in tool description |
| `INJ-002` | critical | inject | Hidden zero-width or bidi Unicode characters |
| `INJ-003` | high | inject | readOnlyHint conflicts with the tool description |
| `HYP-001` | medium | hygiene | Duplicate server name or tool name |
| `HYP-002` | medium | hygiene | Secret passed as a command-line argument |
| `POL-001` | high | policy | Wildcard auto-approval of tool calls |

Full title, rationale (`why`) and remediation (`fix`) for each rule: [`rules/mcp-guard-rules.v1.json`](rules/mcp-guard-rules.v1.json).

### Scoring

Findings are aggregated per `(rule id, target)` pair — one entry per rule per server or per tool — and each severity is weighted once per aggregated finding:

| Severity | Weight |
| --- | --- |
| critical | 25 |
| high | 15 |
| medium | 8 |
| low | 3 |

```
score = round(100 × 120 / (120 + Σ weights))
```

| Grade | Score |
| --- | --- |
| A | 90–100 |
| B | 80–89 |
| C | 65–79 |
| D | 50–64 |
| F | below 50 |

The three bundled presets: **risky** 20 · F · 27 findings · **hardened** 100 · A · 0 findings · **ecom** 84 · B · 2 findings.

---

## Repository layout

```
mcp_guard_check.py                     zero-dependency CLI scanner (Python 3.9+)
rules/
  mcp-guard-rules.v1.json              the 22-rule catalog (JSON)
  mcp-guard-rules.schema.json          JSON Schema draft 2020-12 for the catalog
schemas/
  approval-policy.schema.json          JSON Schema for a 3-tier tool-approval policy
examples/
  presets/{risky,hardened,ecom}.config.json   sample MCP configs
  presets/{risky,hardened,ecom}.tools.json    matching tools/list responses
  approval-policy.example.json         policy generated from the ecom tools/list
tests/
  test_check.py                        unittest suite (22 tests)
```

## CLI reference

```
python3 mcp_guard_check.py CONFIG [--tools TOOLS.json] [options]
```

| Option | What it does |
| --- | --- |
| `--tools FILE` | also scan a tools/list JSON (descriptions, annotations) for `INJ-*` and `HYP-001` findings |
| `--preset risky\|hardened\|ecom` | run a bundled example instead of a file |
| `--json` | machine-readable result (score, grade, summary, findings) |
| `--policy-out FILE` | write a 3-tier `approval-policy.json` that matches `schemas/approval-policy.schema.json` |
| `--fail-on low\|medium\|high\|critical` | exit code `1` when the highest finding severity is at least this level (CI gate) |
| `--list-rules` | print the rule catalog |
| `--version` | print the version |

Exit codes: `0` clean (or below `--fail-on`), `1` findings at or above `--fail-on`, `2` unreadable or invalid input.

`-` as the config path reads from stdin.

### Use it as a pre-commit or CI check

```yaml
# .github/workflows/mcp-config-guard.yml
name: mcp-config-guard
on: [push, pull_request]
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with:
          python-version: "3.12"
      - run: |
          git clone --depth 1 https://github.com/lightpia74/mcp-guard-rules.git /tmp/mcp-guard-rules
          python3 /tmp/mcp-guard-rules/mcp_guard_check.py .mcp.json --fail-on high
```

Config shapes understood: `{"mcpServers": {...}}`, `{"servers": [...]}`, a flat `{"name": {"command": ...}}` map, or a bare array of server objects. Tools can be passed with `--tools`, or embedded in each server as `tools: [...]`.

## Rule catalog (JSON)

`rules/mcp-guard-rules.v1.json` — each rule carries a stable id, category, severity, weight, title, why and fix:

```json
{
  "id": "SUP-001",
  "category": "supply",
  "categoryLabel": "Supply chain",
  "severity": "high",
  "weight": 15,
  "title": "Unpinned npx/uvx package",
  "why": "...",
  "fix": "..."
}
```

Validate it with any JSON Schema draft 2020-12 validator against `rules/mcp-guard-rules.schema.json`. The catalog is the single source of truth for tooling that wants to map findings (for example a policy gate or a report) without re-implementing the rules.

## Tool-approval policy schema

`schemas/approval-policy.schema.json` describes a gateway-ready policy in which **every tool is denied unless listed** (`defaultAction: "deny"`) and each listed tool is placed in one tier:

| Tier | Action | Meaning |
| --- | --- | --- |
| `safe` | `allow` | read-only lookups (`get_*`, `list_*`, `search_*`, or `readOnlyHint: true` with no write wording) |
| `review` | `require_approval` | write / update operations (`create_*`, `update_*`, `delete_*` with no higher signal) |
| `high` | `require_approval` + reason + dry run | outbound, financial, destructive or code-execution actions (`send_*`, `charge_*`, `refund_*`, `execute_*`, descriptions mentioning refunds, payments, deletes, uploads, external webhooks) |

Generate one from a tools/list response:

```bash
python3 mcp_guard_check.py .mcp.json --tools tools_list.json --policy-out approval-policy.json
```

A populated example is in [`examples/approval-policy.example.json`](examples/approval-policy.example.json) (10 tools: 3 safe · 2 review · 5 high).

## Full browser scanner

The CLI covers the 22-rule scan. The browser version at **[ellootools.com/tools/mcp-guard](https://ellootools.com/tools/mcp-guard/?utm_source=github)** adds, still 100% client-side and offline-capable:

- one-click **sanitized config** — every hardcoded secret becomes a `${ENV_VAR}` placeholder, invisible Unicode is stripped from tool text, and it lists the environment variables you need to define;
- live **approval-policy.json / .yaml / Markdown review board** export from the policy builder;
- an **EU AI Act Article 50 readiness kit** — disclosure notice templates, machine-readable marking checklist, and an audit-log starter that is a real SHA-256 hash chain you can verify in the tab.

## Scope and limits

- Heuristic, text-only checks. Encryption, network behaviour at runtime and server-side authorization are out of scope.
- The scanner and templates are **not a legal opinion, a SOC 2 report or a formal EU AI Act conformity assessment**.
- Findings are masked, but a local scan result still points at the location of a live secret: rotate anything that was ever committed or shared.

## Contributing

Rule proposals are welcome: open an issue with (1) the config or tool-description pattern, (2) why it is risky, (3) the safest fix, and (4) a tiny positive and negative example. New rules get a new id; existing ids and weights are never renumbered.

## License

MIT — see [LICENSE](LICENSE).
