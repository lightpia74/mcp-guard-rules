#!/usr/bin/env python3
"""Tests for mcp_guard_check.py (standard library unittest).

Run:  python3 -m unittest discover -s tests -v
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

import mcp_guard_check as mg  # noqa: E402

try:
    import jsonschema  # type: ignore
except Exception:  # noqa: BLE001
    jsonschema = None


def _read(*parts):
    with open(os.path.join(ROOT, *parts), encoding="utf-8") as fh:
        return fh.read()


def _preset(name):
    return _read("examples", "presets", name + ".config.json"), _read("examples", "presets", name + ".tools.json")


class MCPGuardTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        mg._CATALOG = mg.load_catalog()

    # ---- catalog ---------------------------------------------------------
    def test_catalog_22_rules(self):
        rules = mg._CATALOG["rules"]
        self.assertEqual(len(rules), 22)
        self.assertEqual(mg._CATALOG["count"], 22)
        self.assertEqual(len({r["id"] for r in rules}), 22)

    def test_catalog_weight_matches_severity(self):
        weights = mg._CATALOG["scoring"]["weights"]
        for r in mg._CATALOG["rules"]:
            self.assertEqual(r["weight"], weights[r["severity"]], r["id"])

    @unittest.skipIf(jsonschema is None, "jsonschema not installed")
    def test_catalog_matches_schema(self):
        schema = json.loads(_read("rules", "mcp-guard-rules.schema.json"))
        jsonschema.validate(json.loads(_read("rules", "mcp-guard-rules.v1.json")), schema)

    # ---- presets (same expected numbers as the browser E2E suite) --------
    def test_risky_preset(self):
        r = mg.scan(*_preset("risky"))
        self.assertTrue(r["ok"])
        self.assertEqual(r["score"], 20)
        self.assertEqual(r["grade"], "F")
        self.assertEqual(len(r["findings"]), 27)
        got = {f["ruleId"] for f in r["findings"]}
        required = {"SEC-001", "SEC-002", "SEC-003", "SEC-004", "SEC-005", "SEC-006", "SEC-007", "SUP-001",
                    "SUP-002", "EXEC-001", "EXEC-002", "PERM-001", "PERM-002", "NET-001", "INJ-001", "INJ-002",
                    "INJ-003", "POL-001", "HYP-001", "HYP-002"}
        self.assertTrue(required.issubset(got), sorted(required - got))

    def test_risky_zero_width_evidence(self):
        r = mg.scan(*_preset("risky"))
        evi = [e for f in r["findings"] if f["ruleId"] == "INJ-002" for e in f["evidences"]]
        self.assertTrue(any("U+200B" in e for e in evi), evi)
        self.assertTrue(any("U+202E" in e for e in evi), evi)
        self.assertGreaterEqual(len(evi), 2)

    def test_hardened_preset(self):
        r = mg.scan(*_preset("hardened"))
        self.assertEqual(r["score"], 100)
        self.assertEqual(r["grade"], "A")
        self.assertEqual(r["findings"], [])

    def test_ecom_preset(self):
        r = mg.scan(*_preset("ecom"))
        self.assertEqual(r["score"], 84)
        self.assertEqual(r["grade"], "B")
        self.assertEqual({f["ruleId"] for f in r["findings"]}, {"NET-001", "PERM-003"})

    def test_score_separation(self):
        self.assertLess(mg.scan(*_preset("risky"))["score"], mg.scan(*_preset("hardened"))["score"] - 40)

    def test_no_raw_secret_in_findings(self):
        r = mg.scan(*_preset("risky"))
        blob = json.dumps(r["findings"], ensure_ascii=False)
        for raw in ("ghp_3fA9xL2kQ7mNv8TzR4wYb1cE6dH0jS5uP2qK", "sk-proj-8sQ2mX7nL4vK9bT1rY6wZ3cF5hJ0pD2gN8aU",
                    "xoxb-284719302185-482910374821-QwErTyUiOpAsDfGhJkLzXc", "AKIAIOSFODNN7EXAMPLE"):
            self.assertNotIn(raw, blob)

    # ---- classification + policy ------------------------------------------
    def test_policy_tiers_ecom(self):
        _, tools_text = _preset("ecom")
        tl = mg.parse_tools(tools_text, [])
        policy = mg.build_policy(tl["tools"])
        tiers = {t["tool"]: t["tier"] for t in policy["tools"]}
        expected = {"list_orders": "safe", "get_order": "safe", "search_products": "safe",
                    "update_order_status": "review", "create_discount": "review", "issue_refund": "high",
                    "charge_payment": "high", "send_email": "high", "delete_customer": "high",
                    "export_customers": "high"}
        self.assertEqual(tiers, expected)
        self.assertEqual(policy["summary"], {"safe": 3, "review": 2, "high": 5, "total": 10})
        self.assertEqual(policy["defaultAction"], "deny")
        for t in policy["tools"]:
            self.assertEqual(t["requireApproval"], t["tier"] != "safe")

    @unittest.skipIf(jsonschema is None, "jsonschema not installed")
    def test_policy_matches_schema(self):
        schema = json.loads(_read("schemas", "approval-policy.schema.json"))
        for name in ("hardened", "ecom", "risky"):
            _, tools_text = _preset(name)
            tl = mg.parse_tools(tools_text, [])
            jsonschema.validate(mg.build_policy(tl["tools"]), schema)

    # ---- CLI -------------------------------------------------------------
    def _run(self, *args, stdin=None):
        return subprocess.run([sys.executable, os.path.join(ROOT, "mcp_guard_check.py"), *args],
                              input=stdin, capture_output=True, text=True, cwd=ROOT)

    def test_cli_json_risky(self):
        p = self._run("--preset", "risky", "--json")
        self.assertEqual(p.returncode, 0, p.stderr)
        d = json.loads(p.stdout)
        self.assertEqual((d["score"], d["grade"], len(d["findings"])), (20, "F", 27))

    def test_cli_fail_on(self):
        self.assertEqual(self._run("--preset", "risky", "--fail-on", "high").returncode, 1)
        self.assertEqual(self._run("--preset", "hardened", "--fail-on", "high").returncode, 0)
        self.assertEqual(self._run("--preset", "ecom", "--fail-on", "critical").returncode, 0)

    def test_cli_bad_json_exit_2(self):
        p = self._run("-", stdin="{not json")
        self.assertEqual(p.returncode, 2)
        p = self._run("-", stdin="")
        self.assertEqual(p.returncode, 2)
        p = self._run("-", stdin='{"hello": 1}')
        self.assertEqual(p.returncode, 2)

    def test_cli_policy_out(self):
        with tempfile.TemporaryDirectory() as td:
            out = os.path.join(td, "approval-policy.json")
            p = self._run("--preset", "ecom", "--policy-out", out, "--json")
            self.assertEqual(p.returncode, 0, p.stderr)
            with open(out, encoding="utf-8") as fh:
                pol = json.load(fh)
            self.assertEqual(pol["summary"]["total"], 10)

    def test_cli_list_rules(self):
        p = self._run("--list-rules")
        self.assertEqual(p.returncode, 0)
        lines = [l for l in p.stdout.splitlines() if l.strip()]
        self.assertEqual(len(lines), 22)

    def test_cli_file_input_and_tools(self):
        cfg = os.path.join(ROOT, "examples", "presets", "ecom.config.json")
        tools = os.path.join(ROOT, "examples", "presets", "ecom.tools.json")
        p = self._run(cfg, "--tools", tools, "--json")
        self.assertEqual(p.returncode, 0, p.stderr)
        d = json.loads(p.stdout)
        self.assertEqual(d["score"], 84)

    def test_cli_text_output_clean(self):
        p = self._run("--preset", "hardened")
        self.assertEqual(p.returncode, 0)
        self.assertIn("Score: 100/100", p.stdout)
        self.assertIn("utmsource=github".replace("utmsource", "utm_source"), p.stdout)

    # ---- secret pattern edge cases ---------------------------------------
    def test_secret_patterns(self):
        self.assertEqual([m["rule"] for m in mg.find_secret_matches("key: sk-ant-api03-ABCDEFGHIJKLMNOPQRSTUVWX1234")], ["SEC-002"])
        self.assertEqual([m["rule"] for m in mg.find_secret_matches("key: sk-proj-ABCDEFGHIJKLMNOPQRSTUVWX1234")], ["SEC-001"])
        self.assertEqual(mg.find_secret_matches("Bearer ${API_BEARER_TOKEN}"), [])
        self.assertEqual(mg.find_secret_matches("Bearer abcdefghijklmnop"), [{"rule": "SEC-007", "value": "abcdefghijklmnop", "index": 7}])

    def test_placeholder_and_urls(self):
        self.assertTrue(mg.is_placeholder("${GITHUB_TOKEN}"))
        self.assertFalse(mg.is_placeholder("ghp_abc"))
        self.assertTrue(mg.is_insecure_url("http://mcp.example.com/sse"))
        self.assertFalse(mg.is_insecure_url("http://localhost:8080/sse"))
        self.assertFalse(mg.is_insecure_url("https://mcp.example.com/sse"))
        self.assertTrue(mg.is_pinned_spec("@scope/pkg@1.2.3"))
        self.assertFalse(mg.is_pinned_spec("@scope/pkg"))
        self.assertFalse(mg.is_pinned_spec("pkg@latest"))
        self.assertTrue(mg.is_pinned_image("ghcr.io/acme/x:1.0"))
        self.assertFalse(mg.is_pinned_image("ghcr.io/acme/x:latest"))
        self.assertFalse(mg.is_pinned_image("ghcr.io/acme/x"))

    def test_sec008_plaintext_env_value(self):
        cfg = json.dumps({"mcpServers": {"s": {"command": "node", "args": ["a.js"],
                                              "env": {"STRIPE_API_KEY": "plain-value-123456"}}}})
        r = mg.scan(cfg, None)
        self.assertIn("SEC-008", {f["ruleId"] for f in r["findings"]})

    def test_flat_config_shape(self):
        cfg = json.dumps({"filesystem": {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-filesystem"]}})
        r = mg.scan(cfg, None)
        self.assertEqual(r["servers"], ["filesystem"])
        self.assertIn("SUP-001", {f["ruleId"] for f in r["findings"]})


if __name__ == "__main__":
    unittest.main()
