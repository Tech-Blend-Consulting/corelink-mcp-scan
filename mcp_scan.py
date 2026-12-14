#!/usr/bin/env python3
"""CoreLink MCP scan: finds API keys and passwords hardcoded in the MCP config
files that AI coding agents read (.mcp.json, Cursor, VS Code, Claude Desktop,
Windsurf, Gemini CLI and any other JSON file with an "mcpServers" block).

A key typed into an MCP config ends up in git, in screenshots and in every
clone. The fix is to reference an environment variable instead.

Runs as a GitHub Action (action.yml), a pre-commit hook
(.pre-commit-hooks.yaml) or by hand: python3 mcp_scan.py [FILE ...]

Standard library only. It never prints a full secret: every value it reports
is redacted to its first four characters and its length.
"""

import argparse
import json
import os
import re
import subprocess
import sys
from dataclasses import dataclass
from urllib.parse import parse_qsl, urlsplit

SEVERITIES = {"medium": 1, "high": 2, "critical": 3}
MAX_FILE_BYTES = 1_000_000
KNOWN_FILES = (".mcp.json", "mcp.json", "mcp_config.json", "claude_desktop_config.json")
SERVER_KEYS = ("mcpServers", "servers", "mcp_servers")
SECRET_NAME = re.compile(r"(?i)(api[_-]?key|apikey|token|secret|passw(or)?d|pwd|auth|credential|"
                         r"private[_-]?key|access[_-]?key|bearer|\bpat\b|_pat$|client[_-]?secret)")
SECRET_ARG = re.compile(r"(?i)^--?(api[_-]?key|token|secret|password|access[_-]?token|auth)(=(.+))?$")
SECRET_QUERY = re.compile(r"(?i)^(api[_-]?key|apikey|key|token|access[_-]?token|secret|auth|password)$")
# A value that points at a variable, a prompt or a secret store, not a secret.
INDIRECT = re.compile(r"^\$\{?[A-Za-z_][\w:.\-]*\}?$|\$\{(env|input|secret|config):|^\{\{.*\}\}$|"
                      r"^(op|vault|aws-sm|keychain|bw)://|^<.*>$")
PLACEHOLDER_HINTS = ("EXAMPLE", "example", "xxxxxxxx", "XXXXXXXX", "your-", "your_", "YOUR_",
                     "changeme", "placeholder", "dummy", "REPLACE", "replace-me", "...")
TRIAL_URL = ("https://usecorelink.com/create-account?trial=1"
             "&utm_source=github&utm_medium=mcp-scan-action")
ALLOW_MARKER = "corelink-scan:allow"
FIX = ("Reference an environment variable instead, for example ${VAR} in Claude Code's .mcp.json "
       "or ${env:VAR} in VS Code and Cursor, then rotate the key.")


@dataclass
class Finding:
    path: str
    line: int
    server: str
    where: str
    kind: str
    severity: str
    redacted: str


def load_patterns(path):
    with open(path, encoding="utf-8") as f:
        data = json.load(f)
    return [(p["name"], re.compile(p["regex"]), p["severity"]) for p in data["patterns"]]


def redact(value):
    value = value.strip()
    return f"{value[:4]}... ({len(value)} chars)"


def strip_jsonc(text):
    """Remove // and /* */ comments and trailing commas, leaving strings alone."""
    out, i, n, in_str = [], 0, len(text), False
    while i < n:
        c = text[i]
        if in_str:
            out.append(c)
            if c == "\\" and i + 1 < n:
                out.append(text[i + 1])
                i += 2
                continue
            if c == '"':
                in_str = False
            i += 1
            continue
        if c == '"':
            in_str = True
            out.append(c)
            i += 1
        elif text.startswith("//", i):
            while i < n and text[i] != "\n":
                i += 1
        elif text.startswith("/*", i):
            end = text.find("*/", i + 2)
            nl = text.count("\n", i, end if end != -1 else n)
            out.append("\n" * nl)  # keep line numbers
            i = n if end == -1 else end + 2
        else:
            out.append(c)
            i += 1
    return re.sub(r",(\s*[}\]])", r"\1", "".join(out))


def is_literal_secret(value, min_len=8):
    v = value.strip()
    if len(v) < min_len or INDIRECT.search(v) or any(h in v for h in PLACEHOLDER_HINTS):
        return False
    if re.fullmatch(r"(?i)(true|false|null|none|\d+|https?://\S+)", v):
        return False
    return True


def line_of(raw_lines, value, server):
    """Best-effort line number: the first line holding the value, after the server's name."""
    start = 0
    for i, line in enumerate(raw_lines):
        if f'"{server}"' in line:
            start = i
            break
    for i in list(range(start, len(raw_lines))) + list(range(0, start)):
        if value in raw_lines[i]:
            return i + 1
    return start + 1


def find_servers(doc):
    """Yield (name, entry) for every MCP server block, wherever it sits."""
    stack = [doc]
    while stack:
        node = stack.pop()
        if isinstance(node, dict):
            for key, val in node.items():
                if key in SERVER_KEYS and isinstance(val, dict):
                    for name, entry in val.items():
                        if isinstance(entry, dict) and any(k in entry for k in ("command", "url", "serverUrl", "httpUrl", "env", "headers")):
                            yield str(name), entry
                elif isinstance(val, (dict, list)):
                    stack.append(val)
        elif isinstance(node, list):
            stack.extend(node)


def check_value(value, patterns):
    for name, rx, sev in patterns:
        m = rx.search(value)
        if m and not any(h in m.group(0) for h in PLACEHOLDER_HINTS):
            return name, sev
    return None


def scan_config(path, raw, patterns):
    raw_lines = raw.splitlines()
    try:
        doc = json.loads(strip_jsonc(raw))
    except ValueError:
        return [], False
    findings = []

    def add(server, where, value, name_hint):
        if not isinstance(value, str) or not value.strip():
            return
        line = line_of(raw_lines, value, server)
        if ALLOW_MARKER in raw_lines[line - 1]:
            return
        hit = check_value(value, patterns)
        if hit:
            findings.append(Finding(path, line, server, where, hit[0], hit[1], redact(value)))
        elif name_hint and is_literal_secret(value):
            findings.append(Finding(path, line, server, where, "Hardcoded credential", "high", redact(value)))

    add.pattern_hit = lambda v: (check_value(v, patterns) or ("", "medium"))[1] != "medium"

    for server, entry in find_servers(doc):
        for section in ("env", "headers"):
            block = entry.get(section)
            if isinstance(block, dict):
                for key, val in block.items():
                    if not isinstance(val, str):
                        continue
                    hint = bool(SECRET_NAME.search(str(key)))
                    v = val
                    if section == "headers" and str(key).lower() == "authorization":
                        v = re.sub(r"(?i)^(bearer|basic|token)\s+", "", val)
                        hint = True
                    add(server, f"{section}.{key}", v, hint)
        args = entry.get("args")
        if isinstance(args, list):
            prev_flag = False
            for idx, arg in enumerate(args):
                if not isinstance(arg, str):
                    prev_flag = False
                    continue
                m = SECRET_ARG.match(arg)
                if m and m.group(3):
                    add(server, f"args[{idx}]", m.group(3), True)
                    prev_flag = False
                    continue
                if prev_flag:
                    add(server, f"args[{idx}]", arg, True)
                elif "://" in arg:
                    check_url(add, server, f"args[{idx}]", arg)
                else:
                    add(server, f"args[{idx}]", arg, False)
                prev_flag = bool(m)
        for key in ("url", "serverUrl", "httpUrl"):
            if isinstance(entry.get(key), str):
                check_url(add, server, key, entry[key])
    return findings, True


def check_url(add, server, where, url, patterns=None):
    """A provider pattern anywhere in the URL wins; otherwise check its password and query."""
    try:
        parts = urlsplit(url)
    except ValueError:
        return
    if add.pattern_hit(url):
        add(server, where, url, False)
        return
    if parts.password:
        add(server, f"{where} (password)", parts.password, True)
    for k, v in parse_qsl(parts.query):
        if SECRET_QUERY.match(k):
            add(server, f"{where} (?{k}=)", v, True)


def git(*args):
    return subprocess.run(["git", *args], check=True, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE).stdout


def candidate_files():
    """Tracked JSON files that are MCP configs by name or by content."""
    names = [p for p in git("ls-files", "-z").decode("utf-8", "replace").split("\0") if p]
    out = []
    for p in names:
        base = os.path.basename(p)
        if base in KNOWN_FILES:
            out.append(p)
        elif p.endswith((".json", ".jsonc")) and "node_modules/" not in p:
            try:
                if os.path.getsize(p) <= MAX_FILE_BYTES:
                    with open(p, encoding="utf-8", errors="replace") as f:
                        if '"mcpServers"' in f.read():
                            out.append(p)
            except OSError:
                pass
    return out


def esc_data(s):
    return s.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")


def esc_prop(s):
    return esc_data(s).replace(":", "%3A").replace(",", "%2C")


def summary_markdown(findings, files):
    lines = ["## CoreLink MCP scan", ""]
    if not files:
        lines += ["No MCP config files found.", ""]
    elif not findings:
        lines += [f"Checked {len(files)} MCP config file(s). No hardcoded keys.", ""]
    else:
        lines += [f"Found {len(findings)} hardcoded credential(s) in {len(files)} MCP config file(s).", "",
                  "| Severity | Server | Field | Type | Location | Value |",
                  "| --- | --- | --- | --- | --- | --- |"]
        for f in sorted(findings, key=lambda f: (-SEVERITIES[f.severity], f.path, f.line))[:200]:
            lines.append(f"| {f.severity} | `{f.server}` | `{f.where}` | {f.kind} | `{f.path}:{f.line}` | `{f.redacted}` |")
        lines += ["", FIX, ""]
    lines += ["---", "",
              "AI agents run with the keys you give them. CoreLink Identity finds every key and service "
              "account your agents and repositories use, checks which are still live, and replaces "
              f"long-lived keys with short-lived ones. [Start a free trial]({TRIAL_URL}).", ""]
    return "\n".join(lines)


def write_sarif(path, findings, fail_rank):
    sarif = {"version": "2.1.0", "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
             "runs": [{"tool": {"driver": {"name": "CoreLink MCP scan", "informationUri": "https://usecorelink.com",
                                           "rules": [{"id": k, "shortDescription": {"text": k}}
                                                     for k in sorted({f.kind for f in findings})]}},
                       "results": [{"ruleId": f.kind,
                                    "level": "error" if fail_rank and SEVERITIES[f.severity] >= fail_rank else "warning",
                                    "message": {"text": f"{f.kind} in MCP server '{f.server}' {f.where}: {f.redacted}"},
                                    "locations": [{"physicalLocation": {"artifactLocation": {"uri": f.path},
                                                                        "region": {"startLine": f.line}}}]}
                                   for f in findings]}]}
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(sarif, fh, indent=2)


def main(argv=None):
    here = os.path.dirname(os.path.abspath(__file__))
    ap = argparse.ArgumentParser(description="Find keys hardcoded in MCP config files.")
    ap.add_argument("--fail-on", default="high", choices=["medium", "high", "critical", "none"])
    ap.add_argument("--patterns", default=os.path.join(here, "patterns.json"))
    ap.add_argument("--sarif")
    ap.add_argument("--github", action="store_true")
    ap.add_argument("files", nargs="*")
    args = ap.parse_args(argv)

    patterns = load_patterns(args.patterns)
    if args.files:
        files = args.files
    else:
        os.chdir(git("rev-parse", "--show-toplevel").decode().strip())
        files = candidate_files()

    findings, scanned, unreadable = [], [], []
    for p in files:
        try:
            with open(p, encoding="utf-8", errors="replace") as fh:
                raw = fh.read(MAX_FILE_BYTES + 1)
        except OSError:
            continue
        found, ok = scan_config(p, raw, patterns)
        (scanned if ok else unreadable).append(p)
        findings += found

    fail_rank = SEVERITIES.get(args.fail_on, 0)
    failing = [f for f in findings if fail_rank and SEVERITIES[f.severity] >= fail_rank]
    if args.sarif:
        write_sarif(args.sarif, findings, fail_rank)
    if args.github:
        for p in unreadable:
            if os.path.basename(p) in KNOWN_FILES:
                print(f"::warning file={esc_prop(p)}::{esc_data('Could not parse this MCP config as JSON.')}")
        for f in findings:
            level = "error" if fail_rank and SEVERITIES[f.severity] >= fail_rank else "warning"
            title = f"Hardcoded key in MCP server {f.server}"
            print(f"::{level} file={esc_prop(f.path)},line={f.line},title={esc_prop(title)}::"
                  f"{esc_data(f'{f.kind} ({f.severity}) in {f.where}: {f.redacted}. {FIX}')}")
        if os.environ.get("GITHUB_STEP_SUMMARY"):
            with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as fh:
                fh.write(summary_markdown(findings, scanned))
        if os.environ.get("GITHUB_OUTPUT"):
            with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as fh:
                fh.write(f"files={len(scanned)}\nfindings={len(findings)}\nfailing={len(failing)}\n")
    else:
        for f in sorted(findings, key=lambda f: (f.path, f.line)):
            print(f"{f.path}:{f.line}: {f.severity}: {f.kind} in server '{f.server}' {f.where}: {f.redacted}")
        print(f"Checked {len(scanned)} MCP config file(s), {len(findings)} hardcoded credential(s).")
        if findings:
            print(FIX)
            print(f"Find every key your AI agents use with CoreLink Identity: {TRIAL_URL}")
    return 1 if failing else 0


if __name__ == "__main__":
    sys.exit(main())
