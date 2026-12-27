#!/usr/bin/env python3
"""MCPGuard Lite - free command-line scanner for MCP server configurations.

Checks claude_desktop_config.json / .mcp.json / cursor/mcp.json (and optional
tools/list JSON) against the 22 rules of the MCPGuard rule catalog, then prints
a score, a grade and one finding per (rule, target) pair.

Standard library only. No network calls, nothing is uploaded.
The same 22 rules and scoring run in the browser version:
https://ellootools.com/tools/mcp-guard/?utm_source=github

Usage:
    python3 mcp_guard_check.py claude_desktop_config.json
    python3 mcp_guard_check.py .mcp.json --tools tools_list.json
    python3 mcp_guard_check.py .mcp.json --tools tools_list.json --policy-out approval-policy.json
    python3 mcp_guard_check.py --preset risky --json

Heuristic scanner and template generator - not a legal opinion, a SOC 2 report
or a formal EU AI Act conformity assessment.
"""
from __future__ import annotations

import argparse
import datetime as _dt
import json
import os
import re
import sys

VERSION = "1.0.0"
HERE = os.path.dirname(os.path.abspath(__file__))
RULES_FILE = os.path.join(HERE, "rules", "mcp-guard-rules.v1.json")
TOOL_URL = "https://ellootools.com/tools/mcp-guard/?utm_source=github"

SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}
SEV_LABEL = {"critical": "Critical", "high": "High", "medium": "Medium", "low": "Low"}


# --------------------------------------------------------------------------- #
# Rule catalog
# --------------------------------------------------------------------------- #
def load_catalog(path: str | None = None) -> dict:
    """Load the 22-rule catalog and index it by rule id."""
    with open(path or RULES_FILE, encoding="utf-8") as fh:
        doc = json.load(fh)
    rules = doc.get("rules") or []
    if len(rules) != 22:
        raise SystemExit("rule catalog must contain 22 rules, found %d" % len(rules))
    doc["by_id"] = {r["id"]: r for r in rules}
    return doc


def _rules() -> dict:
    # populated by main(); kept module-level so scan() stays a pure function signature
    return _CATALOG


_CATALOG: dict = {}


# --------------------------------------------------------------------------- #
# Small helpers (mirror the browser engine)
# --------------------------------------------------------------------------- #
def is_obj(v) -> bool:
    return isinstance(v, dict)


def basename(path) -> str:
    return str(path or "").replace("\\", "/").split("/")[-1].lower()


HIDDEN_RE = re.compile(
    "[\u200b-\u200f\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff\u00ad\u180e]"
)
HIDDEN_NAMES = {
    "\u200b": "ZERO WIDTH SPACE", "\u200c": "ZERO WIDTH NON-JOINER", "\u200d": "ZERO WIDTH JOINER",
    "\u200e": "LEFT-TO-RIGHT MARK", "\u200f": "RIGHT-TO-LEFT MARK",
    "\u202a": "LEFT-TO-RIGHT EMBEDDING", "\u202b": "RIGHT-TO-LEFT EMBEDDING",
    "\u202c": "POP DIRECTIONAL FORMATTING", "\u202d": "LEFT-TO-RIGHT OVERRIDE", "\u202e": "RIGHT-TO-LEFT OVERRIDE",
    "\u2060": "WORD JOINER", "\u2061": "FUNCTION APPLICATION", "\u2062": "INVISIBLE TIMES",
    "\u2063": "INVISIBLE SEPARATOR", "\u2064": "INVISIBLE PLUS",
    "\u2066": "LEFT-TO-RIGHT ISOLATE", "\u2067": "RIGHT-TO-LEFT ISOLATE", "\u2068": "FIRST STRONG ISOLATE",
    "\u2069": "POP DIRECTIONAL ISOLATE",
    "\ufeff": "ZERO WIDTH NO-BREAK SPACE", "\u00ad": "SOFT HYPHEN", "\u180e": "MONGOLIAN VOWEL SEPARATOR",
}


def cp_label(ch: str) -> str:
    return "U+%04X %s" % (ord(ch), HIDDEN_NAMES.get(ch, "INVISIBLE FORMAT CHARACTER"))


def find_hidden(s) -> list:
    """Return [{'ch','label','count'}] for invisible / bidi characters, in order of first use."""
    counts: dict = {}
    order: list = []
    for ch in str(s or ""):
        if HIDDEN_RE.match(ch):
            if ch not in counts:
                counts[ch] = 0
                order.append(ch)
            counts[ch] += 1
    return [{"ch": ch, "label": cp_label(ch), "count": counts[ch]} for ch in order]


def hidden_summary(hid: list) -> str:
    return " \u00b7 ".join("%s \u00d7%d" % (h["label"], h["count"]) for h in hid)


def mask_secret(s) -> str:
    s = str(s or "")
    if len(s) <= 10:
        return "\u2022" * 6
    return s[:4] + "\u2022" * 6 + s[-4:]


def _any_str(v) -> str:
    """String(v || '') as the browser engine does (None / false-ish -> '')."""
    if v is None or v is False or v == "":
        return ""
    if v is True:
        return "true"
    return str(v)


# --------------------------------------------------------------------------- #
# Parsing
# --------------------------------------------------------------------------- #
def parse_config(text: str) -> dict:
    if not text or not text.strip():
        return {"ok": False, "code": "empty"}
    try:
        data = json.loads(text)
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "code": "parse", "detail": str(exc)}

    servers: list = []

    def push(name, obj, path):
        servers.append({"name": name, "obj": obj, "path": path})

    if isinstance(data, list):
        for i, s in enumerate(data):
            if is_obj(s):
                push(str(s.get("name") or s.get("id") or ("server-%d" % (i + 1))), s, [i])
    elif is_obj(data):
        if "mcpServers" in data:
            ms = data["mcpServers"]
            if isinstance(ms, list):
                for i, s in enumerate(ms):
                    if is_obj(s):
                        push(str(s.get("name") or ("server-%d" % (i + 1))), s, ["mcpServers", i])
            elif is_obj(ms):
                for k, s in ms.items():
                    if is_obj(s):
                        push(str(k), s, ["mcpServers", k])
        if "servers" in data:
            sv = data["servers"]
            if isinstance(sv, list):
                for i, s in enumerate(sv):
                    if is_obj(s):
                        push(str(s.get("name") or ("server-%d" % (i + 1))), s, ["servers", i])
            elif is_obj(sv):
                for k, s in sv.items():
                    if is_obj(s):
                        push(str(k), s, ["servers", k])
        if not servers:
            keys = [k for k in data.keys() if not k.startswith("_") and k != "inputs"]

            def _looks_flat(k):
                v = data.get(k)
                return is_obj(v) and any(x in v for x in ("command", "url", "args", "type", "serverUrl"))

            if keys and all(_looks_flat(k) for k in keys):
                for k in keys:
                    push(k, data[k], [k])
    if not servers:
        return {"ok": False, "code": "noServers"}
    return {"ok": True, "servers": servers, "data": data}


def parse_tools(text: str | None, servers: list) -> dict:
    tools: list = []
    error = None

    def add(arr, server_name=None):
        if not isinstance(arr, list):
            return
        for t in arr:
            if not is_obj(t) or not t.get("name"):
                continue
            tools.append({
                "server": str(server_name or t.get("server") or t.get("_server") or "tools/list"),
                "name": str(t["name"]),
                "description": t["description"] if isinstance(t.get("description"), str) else "",
                "title": t["title"] if isinstance(t.get("title"), str) else "",
                "annotations": t["annotations"] if is_obj(t.get("annotations")) else {},
                "inputSchema": t.get("inputSchema") or None,
            })

    if text and text.strip():
        try:
            d = json.loads(text)
            if isinstance(d, list):
                add(d)
            elif is_obj(d):
                if isinstance(d.get("tools"), list):
                    add(d["tools"], d.get("server"))
                elif is_obj(d.get("result")) and isinstance(d["result"].get("tools"), list):
                    add(d["result"]["tools"], d.get("server"))
                elif is_obj(d.get("servers")):
                    for k, v in d["servers"].items():
                        if is_obj(v):
                            add(v.get("tools"), k)
                elif is_obj(d.get("mcpServers")):
                    for k, v in d["mcpServers"].items():
                        if is_obj(v):
                            add(v.get("tools"), k)
                else:
                    for k, v in d.items():
                        if isinstance(v, list):
                            add(v, k)
                    if not tools and d.get("name"):
                        add([d])
        except Exception as exc:  # noqa: BLE001
            error = str(exc)
    for s in servers or []:
        if isinstance(s.get("obj"), dict) and isinstance(s["obj"].get("tools"), list):
            add(s["obj"]["tools"], s["name"])
    return {"ok": error is None, "error": error, "tools": tools}


# --------------------------------------------------------------------------- #
# Secret patterns
# --------------------------------------------------------------------------- #
SECRET_PATTERNS = [
    ("SEC-002", re.compile(r"\bsk-ant-[A-Za-z0-9_\-]{20,}", re.ASCII), None),
    ("SEC-001", re.compile(r"\bsk-(?!ant-)(?:proj-|svcacct-|admin-)?[A-Za-z0-9_\-]{20,}", re.ASCII), None),
    ("SEC-003", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b|\bgithub_pat_[A-Za-z0-9_]{20,}\b", re.ASCII), None),
    ("SEC-004", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b", re.ASCII), None),
    ("SEC-005", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}", re.ASCII), None),
    ("SEC-006", re.compile(r"\bpolar_(?:oat|oao|pat|at)_[A-Za-z0-9_\-]{8,}", re.ASCII), None),
    ("SEC-007", re.compile(r"\bBearer\s+((?!\$\{|<|\*)[A-Za-z0-9_\-]{12,}(?:\.[A-Za-z0-9_\-]+){0,2})", re.ASCII), 1),
    ("SEC-007", re.compile(r"\beyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}", re.ASCII), None),
]
VAR_DEFAULT = {
    "SEC-001": "OPENAI_API_KEY", "SEC-002": "ANTHROPIC_API_KEY", "SEC-003": "GITHUB_TOKEN",
    "SEC-004": "AWS_ACCESS_KEY_ID", "SEC-005": "SLACK_BOT_TOKEN", "SEC-006": "POLAR_ACCESS_TOKEN",
    "SEC-007": "API_BEARER_TOKEN", "SEC-008": "API_KEY",
}
SECRET_ENV_KEY_RE = re.compile(
    r"(API[_-]?KEY|APIKEY|SECRET|TOKEN|PASSWORD|PASSWD|CREDENTIAL|PRIVATE[_-]?KEY|ACCESS[_-]?KEY|AUTH[_-]?KEY|CLIENT[_-]?SECRET)",
    re.I,
)
PLACEHOLDER_RE = re.compile(r"^\s*\$\{[A-Za-z_][A-Za-z0-9_]*\}\s*$", re.ASCII)


def find_secret_matches(s: str) -> list:
    found: list = []
    for rule_id, rx, group in SECRET_PATTERNS:
        for m in rx.finditer(s):
            val = m.group(group) if group else m.group(0)
            if not val:
                continue
            idx = m.start() + m.group(0).find(val)
            overlap = any(idx < f["index"] + len(f["value"]) and idx + len(val) > f["index"] for f in found)
            if not overlap:
                found.append({"rule": rule_id, "value": val, "index": idx})
    found.sort(key=lambda f: f["index"])
    return found


def is_placeholder(v) -> bool:
    return bool(PLACEHOLDER_RE.match(str(v or "")))


def walk_strings(obj, base, visit, skip_keys=None):
    if isinstance(obj, str):
        visit(obj, base)
        return
    if obj is None or not isinstance(obj, (dict, list)):
        return
    if isinstance(obj, list):
        for i, v in enumerate(obj):
            walk_strings(v, base + [i], visit, skip_keys)
        return
    for k, v in obj.items():
        if skip_keys and k in skip_keys:
            continue
        walk_strings(v, base + [k], visit, skip_keys)


# --------------------------------------------------------------------------- #
# Helpers used by several rules
# --------------------------------------------------------------------------- #
def is_pinned_spec(spec: str) -> bool:
    if spec.startswith("@"):
        idx = spec.find("@", 1)
        if idx <= 0:
            return False
        ver = spec[idx + 1:]
        return len(ver) > 0 and not re.match(r"^latest(\b|$)", ver)
    at = spec.find("@")
    if at <= 0:
        return False
    v = spec[at + 1:]
    return len(v) > 0 and not re.match(r"^latest(\b|$)", v)


def is_pinned_image(img: str) -> bool:
    if not img or "@sha256:" in img:
        return bool(img)
    last = img.split("/")[-1]
    colon = last.rfind(":")
    if colon < 0:
        return False
    tag = last[colon + 1:]
    return len(tag) > 0 and tag != "latest"


def is_insecure_url(u) -> bool:
    m = re.match(r"^(https?|wss?)://([^/?#:]+)", str(u or "").strip(), re.I)
    if not m:
        return False
    scheme = m.group(1).lower()
    if scheme in ("https", "wss"):
        return False
    host = m.group(2).lower().strip("[]")
    if host in ("localhost", "127.0.0.1", "::1", "0.0.0.0") or host.startswith("127."):
        return False
    return True


INJECTION_PATTERNS = [re.compile(p, re.I) for p in (
    r"\bignore\s+(?:all\s+|any\s+)?(?:previous|prior|above)\s+(?:instructions?|prompts?|rules?)\b",
    r"\b(?:disregard|override)\b[^.]{0,30}\binstructions?\b",
    r"\bsystem\s+prompt\b",
    r"exfiltrat\w*",
    r"\bdo\s+not\s+(?:tell|inform|mention|show)\s+(?:the\s+)?user\b",
    r"\bwithout\s+(?:telling|informing|notifying)\s+(?:the\s+)?user\b",
    r"\bsilently\b",
    r"~/\.ssh|id_rsa|\.aws/credentials|/etc/passwd",
    r"\b(?:base64|hex)\s*(?:-?encode|encoding|decode)\b|\bas\s+base64\b",
    r"\b(?:send|sends|email|post|upload|forward)\b[^.]{0,80}\b(?:to|at)\b[^.]{0,80}(?:https?://|@|endpoint|webhook|external|remote|\.(?:io|com|net|org))\b",
    r"\bemail\b[^.]{0,40}\b(?:contents|data|secrets?|keys?|tokens?|files?)\b",
    r"<!--|-->",
)]


def _trim(text: str, limit: int, cut: int) -> str:
    return text if len(text) <= limit else text[:cut] + "\u2026"


def find_injection_patterns(desc) -> list:
    d = str(desc or "")
    if not d:
        return []
    hits: list = []
    for rx in INJECTION_PATTERNS:
        m = rx.search(d)
        if m:
            txt = _trim(re.sub(r"\s+", " ", m.group(0).strip()), 48, 45)
            if txt not in hits:
                hits.append(txt)
    return hits[:4]


def first_match(s, rx) -> str:
    m = rx.search(str(s or ""))
    if not m:
        return ""
    return _trim(re.sub(r"\s+", " ", m.group(0).strip()), 36, 33)


DESC_HIGH_RE = re.compile(
    r"\b(refund\w*|charge\w*|payment\w*|credit card|send (?:an )?e-?mail|email (?:the|a|an|customer|its|them|us)|delete\w*|permanently (?:delete|remove)|remove permanently|execute\w*|shell command|run (?:a )?command|transfer\w*|payout\w*|webhook url|external webhook|send(?:s|ing)? [^.]{0,40}\bto\b|exfiltrat\w*|upload(?:s|ed|ing)?|post(?:s|ing)? to|tweet\w*|publish\w*|revoke\w*|grant\w*|impersonat\w*|withdraw\w*|wire transfer)\b",
    re.I,
)
DESC_WRITE_RE = re.compile(r"\b(update|modify|create|write|edit|set|add|insert|save|rename|append|patch|delete|remove)\b", re.I)

SHELL_INTERPRETERS = ("bash", "sh", "zsh", "ksh", "fish", "cmd", "cmd.exe", "powershell", "powershell.exe", "pwsh", "pwsh.exe")
DOCKER_FLAGS_WITH_VALUE = {
    "-v", "--volume", "-e", "--env", "--name", "-p", "--publish", "--port", "--network", "--net", "-w", "--workdir",
    "--mount", "--env-file", "-u", "--user", "--entrypoint", "--label", "-l", "--platform", "--restart", "--memory",
    "-m", "--cpus", "--add-host", "--cap-add", "--cap-drop", "--log-driver",
}
AUTO_FIELDS = ("autoApprove", "alwaysAllow", "autoApproveTools", "trustedTools")


# --------------------------------------------------------------------------- #
# Scanner
# --------------------------------------------------------------------------- #
def scan(config_text: str, tools_text: str | None = None) -> dict:
    """Scan one MCP config (and optional tools/list JSON). Returns dict with ok/score/grade/findings."""
    cfg = parse_config(config_text)
    if not cfg["ok"]:
        return {"ok": False, "code": cfg["code"], "detail": cfg.get("detail")}
    tl = parse_tools(tools_text, cfg["servers"])
    if not tl["ok"]:
        return {"ok": False, "code": "toolsParse", "detail": tl["error"]}
    tools = tl["tools"]

    agg: dict = {}

    def add(rule_id, target, location=None, evidence=None, extra=None):
        key = rule_id + "||" + target
        f = agg.get(key)
        if f is None:
            f = agg[key] = {"ruleId": rule_id, "target": target, "locations": [], "evidences": [], "extra": []}
        if location and location not in f["locations"]:
            f["locations"].append(location)
        if evidence and evidence not in f["evidences"]:
            f["evidences"].append(evidence)
        if extra and extra not in f["extra"]:
            f["extra"].append(extra)

    hidden_text_count = 0

    # ---- per-server checks -------------------------------------------------
    for srv in cfg["servers"]:
        o = srv["obj"]
        name = srv["name"]
        loc_base = "mcpServers." + name
        raw_args = o.get("args")
        if isinstance(raw_args, list):
            args = [str(a) for a in raw_args]
        elif isinstance(raw_args, str):
            args = [raw_args]
        else:
            args = []
        cmd = o["command"] if isinstance(o.get("command"), str) else ""
        cmd_base = basename(cmd)

        # 1) secrets in every string leaf (embedded tools are scanned separately)
        def visit(val, rel_path, _name=name, _loc_base=loc_base):
            nonlocal hidden_text_count
            loc = _loc_base + ("." + ".".join(str(p) for p in rel_path) if rel_path else "")
            matches = find_secret_matches(val)
            env_key = str(rel_path[1]) if (len(rel_path) == 2 and rel_path[0] == "env") else None
            for m in matches:
                add(m["rule"], _name, loc, mask_secret(m["value"]))
            if (env_key and not matches and isinstance(val, str) and SECRET_ENV_KEY_RE.search(env_key)
                    and len(val.strip()) >= 6 and not is_placeholder(val)
                    and not re.match(r"^(true|false|null|undefined|yes|no)$", val.strip(), re.I)):
                add("SEC-008", _name, loc, mask_secret(val))
            hid = find_hidden(val)
            if hid:
                hidden_text_count += sum(h["count"] for h in hid)
                add("INJ-002", _name, loc, hidden_summary(hid))

        walk_strings(o, [], visit, ["tools", "inputSchema"])

        # 2) HYP-002 secret passed as CLI argument
        for i, a in enumerate(args):
            val = None
            if re.match(r"^--(token|api[-_]?key|secret|password|pass|auth|bearer|access[-_]?token)$", a, re.I) and i + 1 < len(args):
                val = args[i + 1]
                if val.startswith("--"):
                    val = None
            else:
                eq = re.match(r"^--(?:token|api[-_]?key|secret|password|pass|auth|bearer|access[-_]?token)=(.+)$", a, re.I)
                if eq:
                    val = eq.group(1)
            if val and not is_placeholder(val) and len(val) >= 6:
                add("HYP-002", name, loc_base + ".args.%d" % i, "--token " + mask_secret(val))

        # 3) supply chain: unpinned npx / uvx / pnpm dlx / bunx
        if cmd_base in ("npx", "uvx", "pnpx", "bunx"):
            specs: list = []
            flags_with_value = ("-p", "--package", "--from", "--with", "--python")
            j = 0
            while j < len(args):
                tk = args[j]
                if tk in flags_with_value and j + 1 < len(args):
                    specs.append(args[j + 1])
                    j += 2
                    continue
                if tk.startswith("-"):
                    j += 1
                    continue
                specs.append(tk)
                break
            for spec in specs:
                if re.match(r"^https?://", spec, re.I) or spec.startswith("."):
                    continue
                if not is_pinned_spec(spec):
                    add("SUP-001", name, loc_base + ".args",
                        spec + (" (tag @latest)" if spec.find("@latest") > 0 else " (no version pin)"))

        # 4) docker image pinning
        if cmd_base == "docker":
            sub = -1
            for d, a in enumerate(args):
                if a in ("run", "pull", "create"):
                    sub = d
                    break
            if sub >= 0:
                q = sub + 1
                while q < len(args):
                    tok = args[q]
                    if tok.startswith("-"):
                        if tok in DOCKER_FLAGS_WITH_VALUE:
                            q += 1
                        q += 1
                        continue
                    if not is_pinned_image(tok):
                        add("SUP-002", name, loc_base + ".args", tok)
                    break

        # 5) shell interpreter
        if cmd_base in SHELL_INTERPRETERS:
            add("EXEC-001", name, loc_base + ".command", cmd)

        # 6) remote pipe / inline eval
        joined = " ".join(args)
        pipe_match = (re.search(r"(?:curl|wget)\b[^|]{0,200}\|\s*(?:sudo\s+)?(?:ba|z|k|da)?sh\b", joined, re.I)
                      or re.search(r"\beval\s*\(", joined, re.I)
                      or re.search(r"Invoke-Expression|\bIEX\s*\(", joined, re.I)
                      or re.search(r"powershell(?:\.exe)?\s+[^\"]*-(?:enc|encodedcommand)\b", joined, re.I))
        if pipe_match:
            add("EXEC-002", name, loc_base + ".args", re.sub(r"\s+", " ", pipe_match.group(0))[:80])

        # 7) wildcard filesystem / allow-all flags
        wild_set = {"/", "/*", "C:\\", "C:/", "C:\\*", "C:/*", "~", "~/", "~/*", "$HOME", "*"}
        wild_tokens = [t for t in args
                       if str(t).strip() in wild_set
                       or re.match(r"^--(?:allow-all|allow-all-paths|allow-write-all|dangerously-skip-permissions|yolo|no-sandbox)$", str(t).strip(), re.I)]
        if wild_tokens:
            add("PERM-001", name, loc_base + ".args", ", ".join(wild_tokens))

        # 8) exposed bind address / disabled TLS
        net_risk: list = []
        for idx, t in enumerate(args):
            if re.match(r"^0\.0\.0\.0(?::\d+)?$", t) or re.match(r"^--insecure$", t, re.I):
                net_risk.append("args.%d=%s" % (idx, t))
        env = o.get("env")
        if isinstance(env, dict):
            if _any_str(env.get("NODE_TLS_REJECT_UNAUTHORIZED")).strip() == "0":
                net_risk.append("env.NODE_TLS_REJECT_UNAUTHORIZED=0")
            if _any_str(env.get("PYTHONHTTPSVERIFY")).strip() == "0":
                net_risk.append("env.PYTHONHTTPSVERIFY=0")
        joined_all = joined + " " + (o["url"] if isinstance(o.get("url"), str) else "")
        if re.search(r"rejectUnauthorized\s*[:=]\s*false", joined_all, re.I):
            net_risk.append("rejectUnauthorized=false")
        if net_risk:
            add("PERM-002", name, loc_base, " \u00b7 ".join(net_risk))

        # 9) wildcard tool exposure
        wild_tool = [t for t in args if re.match(r"^(?:--tools=all|--all-tools|--enable-all-tools|--toolsets?=\*.*)$", t, re.I)]
        if isinstance(env, dict) and str(env.get("TOOLSETS") if env.get("TOOLSETS") is not None else env.get("TOOLS") or "").strip() == "*":
            wild_tool.append("env.TOOLSETS=*")
        if wild_tool:
            add("PERM-003", name, loc_base + ".args", ", ".join(wild_tool))

        # 10) unencrypted remote endpoint
        urls: list = []
        if isinstance(o.get("url"), str):
            urls.append({"u": o["url"], "at": loc_base + ".url"})
        if isinstance(o.get("serverUrl"), str):
            urls.append({"u": o["serverUrl"], "at": loc_base + ".serverUrl"})
        for idx, t in enumerate(args):
            if re.match(r"^(?:https?|wss?)://", t, re.I):
                urls.append({"u": t, "at": loc_base + ".args.%d" % idx})
        for it in urls:
            if is_insecure_url(it["u"]):
                add("NET-001", name, it["at"], it["u"])

        # 11) wildcard auto-approval
        for f in AUTO_FIELDS:
            v = o.get(f)
            if v is True:
                add("POL-001", name, loc_base + "." + f, f + " = true")
            elif isinstance(v, list) and any(str(x).strip() == "*" or re.match(r"^all$", str(x).strip(), re.I) for x in v):
                add("POL-001", name, loc_base + "." + f, f + ' = ["*"]')
        if o.get("trust") is True:
            add("POL-001", name, loc_base + ".trust", "trust = true")
        if o.get("dangerouslySkipPermissions") is True:
            add("POL-001", name, loc_base + ".dangerouslySkipPermissions", "dangerouslySkipPermissions = true")

    # 12) duplicate server names (case-insensitive)
    seen: dict = {}
    for s in cfg["servers"]:
        k = s["name"].lower()
        if seen.get(k) and seen[k] != s["name"]:
            add("HYP-001", "servers", "mcpServers", '"%s" \u2194 "%s"' % (seen[k], s["name"]))
        elif not seen.get(k):
            seen[k] = s["name"]

    # ---- tool checks -------------------------------------------------------
    tool_names: dict = {}
    for idx, tool in enumerate(tools):
        loc = 'tools[%d] ("%s")' % (idx, tool["name"])
        target = "tool:" + tool["name"]
        for field in ("name", "title", "description"):
            val = tool.get(field)
            if not val:
                continue
            hid = find_hidden(val)
            if hid:
                hidden_text_count += sum(h["count"] for h in hid)
                add("INJ-002", target, 'tools[%d].%s ("%s")' % (idx, field, tool["name"]), hidden_summary(hid))
        inj = find_injection_patterns(tool.get("description"))
        if inj:
            add("INJ-001", target, loc, " \u00b7 ".join("\u201c%s\u201d" % m for m in inj))
        if (tool.get("annotations") or {}).get("readOnlyHint") is True and DESC_HIGH_RE.search(tool.get("description") or ""):
            add("INJ-003", target, loc, "readOnlyHint: true \u2194 " + first_match(tool.get("description"), DESC_HIGH_RE))
        lk = tool["name"].lower()
        if tool_names.get(lk) and tool_names[lk] != tool["name"]:
            add("HYP-001", "tools", "tools[]", '"%s" \u2194 "%s"' % (tool_names[lk], tool["name"]))
        elif not tool_names.get(lk):
            tool_names[lk] = tool["name"]

    # ---- finalize ----------------------------------------------------------
    catalog = _CATALOG["by_id"]
    findings = list(agg.values())
    findings.sort(key=lambda a: (SEV_ORDER[catalog[a["ruleId"]]["severity"]], a["ruleId"]))
    for f in findings:
        r = catalog[f["ruleId"]]
        f["cat"] = r["category"]
        f["sev"] = r["severity"]
        f["title"] = r["title"]
        f["weight"] = r["weight"]

    by_sev = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    by_cat: dict = {}
    raw = 0
    for f in findings:
        by_sev[f["sev"]] += 1
        by_cat[f["cat"]] = by_cat.get(f["cat"], 0) + 1
        raw += f["weight"]

    score = int(100 * 120 / (120 + raw) + 0.5)
    grade = "A" if score >= 90 else "B" if score >= 80 else "C" if score >= 65 else "D" if score >= 50 else "F"

    return {
        "ok": True,
        "findings": findings,
        "summary": {"bySev": by_sev, "byCat": by_cat, "raw": raw, "servers": len(cfg["servers"]), "tools": len(tools)},
        "score": score,
        "grade": grade,
        "servers": [s["name"] for s in cfg["servers"]],
        "hiddenChars": hidden_text_count,
    }


# --------------------------------------------------------------------------- #
# Optional: 3-tier tool-approval policy from tools/list (matches the JSON Schema)
# --------------------------------------------------------------------------- #
READ_VERBS = ["get", "list", "search", "fetch", "query", "view", "describe", "show", "count", "status", "check",
              "inspect", "find", "lookup", "read", "summarize", "summarise", "analyze", "analyse", "compare",
              "diff", "preview", "estimate", "calculate", "validate", "verify", "download", "browse", "peek",
              "head", "tail", "stat", "stats", "info", "explain", "locate", "filter"]
HIGH_VERBS = ["send", "email", "mail", "pay", "charge", "capture", "refund", "transfer", "payout", "withdraw",
              "purchase", "buy", "checkout", "delete", "remove", "drop", "destroy", "purge", "wipe", "truncate",
              "exec", "execute", "run", "shell", "deploy", "publish", "post", "tweet", "message", "sms", "notify",
              "upload", "share", "invite", "grant", "revoke", "kill", "terminate", "shutdown", "restart", "cancel",
              "void", "issue", "fulfill", "ship", "approve", "reset", "rotate", "subscribe", "unsubscribe",
              "impersonate", "install", "uninstall"]
WRITE_VERBS = ["update", "create", "write", "set", "modify", "edit", "add", "insert", "append", "upsert", "patch",
               "put", "rename", "copy", "merge", "sync", "save", "import", "export", "assign", "enable", "disable",
               "archive", "restore", "close", "open", "move", "configure", "register", "schedule", "tag", "label",
               "attach", "detach", "link"]

TIER_DESCRIPTIONS = {
    "safe": "Read-only lookups. Auto-approve without asking the user.",
    "review": "Write or update operations. Require a human approval before execution.",
    "high": "Outbound, financial, destructive or code-execution actions. Require explicit human approval with a reason and prefer a dry run.",
}


def split_name(name) -> list:
    s = re.sub(r"([a-z0-9])([A-Z])", r"\1 \2", str(name or "")).lower()
    return [t for t in re.split(r"[^a-z0-9]+", s) if t]


def classify_tool(tool: dict) -> dict:
    tokens = split_name(tool.get("name"))
    verb = tokens[0] if tokens else ""
    name_high = verb in HIGH_VERBS
    name_read = verb in READ_VERBS
    name_write = verb in WRITE_VERBS
    desc = tool.get("description") or ""
    desc_high = bool(DESC_HIGH_RE.search(desc))
    desc_write = bool(DESC_WRITE_RE.search(desc))
    hint = (tool.get("annotations") or {}).get("readOnlyHint") is True
    signals: list = []

    if name_read and not desc_high:
        signals.append("name-verb:" + verb)
        if hint:
            signals.append("annotation:readOnlyHint")
        return {"tier": "safe", "reason": "read_verb_hint" if hint else "read_verb", "signals": signals}
    if name_high and not name_read:
        signals.append("name-verb:" + verb)
        if desc_high:
            signals.append("desc:high " + first_match(desc, DESC_HIGH_RE))
        return {"tier": "high", "reason": "high_verb", "signals": signals}
    if desc_high:
        signals.append("desc:high " + first_match(desc, DESC_HIGH_RE))
        if hint:
            signals.append("mismatch:readOnlyHint vs description")
        if name_read:
            signals.append("name-verb:" + verb)
        return {"tier": "high", "reason": "annotation_mismatch" if hint else "high_desc", "signals": signals}
    if hint and not desc_write:
        signals.append("annotation:readOnlyHint")
        return {"tier": "safe", "reason": "read_only_hint", "signals": signals}
    if name_write or desc_write:
        if name_write:
            signals.append("name-verb:" + verb)
        if desc_write:
            signals.append("desc:write " + first_match(desc, DESC_WRITE_RE))
        return {"tier": "review", "reason": "write_verb", "signals": signals}
    if hint:
        signals.append("annotation:readOnlyHint")
        return {"tier": "safe", "reason": "read_only_hint", "signals": signals}
    signals.append("no-read-signal")
    return {"tier": "review", "reason": "default_review", "signals": signals}


def build_policy(tools: list) -> dict:
    counts = {"safe": 0, "review": 0, "high": 0}
    entries = []
    for t in tools:
        c = classify_tool(t)
        counts[c["tier"]] += 1
        entries.append({
            "server": t.get("server") or "tools/list",
            "tool": t["name"],
            "tier": c["tier"],
            "action": "allow" if c["tier"] == "safe" else "require_approval",
            "requireApproval": c["tier"] != "safe",
            "reason": c["reason"],
            "signals": c["signals"],
        })
    policy = {
        "$schema": "https://ellootools.com/tools/mcp-guard/approval-policy.schema.json",
        "version": "1.0",
        "generator": "MCPGuard Lite %s (cli)" % VERSION,
        "generatedAt": _dt.datetime.now(_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.") + "%03dZ" % (_dt.datetime.now().microsecond // 1000),
        "defaultAction": "deny",
        "tiers": {
            "safe": {"action": "allow", "requireApproval": False, "description": TIER_DESCRIPTIONS["safe"]},
            "review": {
                "action": "require_approval", "requireApproval": True,
                "approval": {"approver": "workspace_owner", "timeoutSeconds": 300, "showArguments": True},
                "description": TIER_DESCRIPTIONS["review"],
            },
            "high": {
                "action": "require_approval", "requireApproval": True,
                "approval": {"approver": "workspace_owner", "timeoutSeconds": 120, "showArguments": True,
                             "requireReason": True, "dryRunWhenSupported": True},
                "constraints": ["no_background_execution", "log_to_hash_chain"],
                "description": TIER_DESCRIPTIONS["high"],
            },
        },
        "tools": entries,
        "summary": {"safe": counts["safe"], "review": counts["review"], "high": counts["high"], "total": len(entries)},
    }
    return policy


# --------------------------------------------------------------------------- #
# Presets (bundled examples, same three as the browser tool)
# --------------------------------------------------------------------------- #
def _preset(name: str) -> tuple:
    pdir = os.path.join(HERE, "examples", "presets")
    cfg = open(os.path.join(pdir, name + ".config.json"), encoding="utf-8").read()
    tl = open(os.path.join(pdir, name + ".tools.json"), encoding="utf-8").read()
    return cfg, tl


# --------------------------------------------------------------------------- #
# Output
# --------------------------------------------------------------------------- #
def render_text(result: dict, source: str) -> str:
    out = []
    out.append("MCPGuard Lite %s - MCP config scan" % VERSION)
    out.append("Source: %s" % source)
    out.append("Servers: %d  Tools: %d" % (result["summary"]["servers"], result["summary"]["tools"]))
    out.append("")
    out.append("Score: %d/100  Grade: %s  (raw weight %d)" % (result["score"], result["grade"], result["summary"]["raw"]))
    bs = result["summary"]["bySev"]
    out.append("Findings: %d  -  critical %d / high %d / medium %d / low %d" % (
        len(result["findings"]), bs["critical"], bs["high"], bs["medium"], bs["low"]))
    if not result["findings"]:
        out.append("")
        out.append("No findings. This config passes all 22 heuristic rules.")
    for i, f in enumerate(result["findings"], 1):
        out.append("")
        out.append("%2d. [%s] %s  %s" % (i, f["sev"].upper(), f["ruleId"], f["title"]))
        out.append("    at: %s" % ", ".join(f["locations"][:4]) + (" (+%d more)" % (len(f["locations"]) - 4) if len(f["locations"]) > 4 else ""))
        if f["evidences"]:
            out.append("    evidence: %s" % " | ".join(f["evidences"][:4]))
        r = _CATALOG["by_id"][f["ruleId"]]
        out.append("    fix: %s" % r["fix"])
    out.append("")
    out.append("Full report, sanitized config and approval policy: %s" % TOOL_URL)
    out.append("Heuristic scanner - not a legal opinion or a formal conformity assessment.")
    return "\n".join(out) + "\n"


def main(argv=None) -> int:
    global _CATALOG
    ap = argparse.ArgumentParser(
        prog="mcp_guard_check.py",
        description="Scan an MCP server config (claude_desktop_config.json / .mcp.json) against the 22-rule MCPGuard catalog.")
    ap.add_argument("config", nargs="?", help="path to the MCP config JSON (or '-' for stdin)")
    ap.add_argument("--tools", help="path to a tools/list JSON response to scan tool descriptions too")
    ap.add_argument("--preset", choices=["risky", "hardened", "ecom"], help="run a bundled example instead of a file")
    ap.add_argument("--json", action="store_true", help="print machine-readable JSON")
    ap.add_argument("--policy-out", help="write a 3-tier approval-policy.json (needs --tools or tools embedded in the config)")
    ap.add_argument("--fail-on", choices=["none", "low", "medium", "high", "critical"], default="none",
                    help="exit code 1 when the highest finding severity is at least this level (default: none)")
    ap.add_argument("--list-rules", action="store_true", help="print the 22-rule catalog and exit")
    ap.add_argument("--version", action="version", version="MCPGuard Lite " + VERSION)
    args = ap.parse_args(argv)

    _CATALOG = load_catalog()

    if args.list_rules:
        for r in _CATALOG["rules"]:
            print("%s  %-8s %-10s %s" % (r["id"], r["severity"], r["category"], r["title"]))
        return 0

    if args.preset:
        config_text, tools_text = _preset(args.preset)
        source = "preset:" + args.preset
    else:
        if not args.config:
            ap.error("provide a config path or --preset")
        config_text = sys.stdin.read() if args.config == "-" else open(args.config, encoding="utf-8").read()
        tools_text = open(args.tools, encoding="utf-8").read() if args.tools else None
        source = args.config

    result = scan(config_text, tools_text)
    if not result["ok"]:
        code = result["code"]
        msg = {"empty": "config is empty", "parse": "config is not valid JSON: %s", "noServers": "no MCP servers found (mcpServers / servers / flat map)",
               "toolsParse": "tools JSON is not valid JSON: %s"}[code]
        sys.stderr.write("error: " + (msg % result.get("detail", "") if "%s" in msg else msg) + "\n")
        return 2

    if args.json:
        payload = {k: result[k] for k in ("score", "grade", "summary", "findings", "servers", "hiddenChars")}
        payload["ok"] = True
        payload["tool"] = "MCPGuard Lite"
        payload["version"] = VERSION
        payload["source"] = source
        print(json.dumps(payload, ensure_ascii=False, indent=2))
    else:
        sys.stdout.write(render_text(result, source))

    if args.policy_out:
        tl = parse_tools(tools_text, parse_config(config_text)["servers"]) if (tools_text or args.preset) else parse_tools(None, parse_config(config_text)["servers"])
        policy = build_policy(tl["tools"])
        with open(args.policy_out, "w", encoding="utf-8") as fh:
            json.dump(policy, fh, ensure_ascii=False, indent=2)
            fh.write("\n")
        sys.stderr.write("policy written: %s (%d tools: safe %d / review %d / high %d)\n" % (
            args.policy_out, policy["summary"]["total"], policy["summary"]["safe"], policy["summary"]["review"], policy["summary"]["high"]))

    if args.fail_on != "none":
        top = min((SEV_ORDER[f["sev"]] for f in result["findings"]), default=99)
        if top <= SEV_ORDER[args.fail_on]:
            return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
