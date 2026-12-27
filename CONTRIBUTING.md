# Contributing

Thanks for helping make MCP configs safer.

## Proposing a rule

Open an issue with:

1. **Pattern** — the config snippet or tool description that should be flagged (redact real secrets).
2. **Why it is risky** — the concrete failure mode, in one or two sentences.
3. **Safest fix** — what the user should change it to.
4. **Positive and negative example** — one input that must trigger the rule and one that must not (for example `${ENV_VAR}` references must never trigger).

Accepted rules get a new id in the next free slot of their category (`SEC`, `SUP`, `EXEC`, `PERM`, `NET`, `INJ`, `HYP`, `POL`). Existing ids, weights and score thresholds are never renumbered.

## Changing code

```bash
python3 -m unittest discover -s tests -v
python3 mcp_guard_check.py --preset risky
python3 mcp_guard_check.py --preset hardened
python3 mcp_guard_check.py --preset ecom
```

- Keep the CLI standard-library only.
- A change that alters a preset score or finding count must update the numbers in `README.md` and `tests/test_check.py` in the same pull request.
- Never log or print an unmasked secret value.
- English only in code, docs and examples.

## Reporting a security issue

If you find a way for the scanner to leak a secret into its output, open a private security advisory on this repository rather than a public issue.
