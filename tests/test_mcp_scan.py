"""Tests for mcp_scan.py. Run: python3 -m unittest discover -s tests

Fake keys are assembled at run time so no literal key sits in this file.
"""

import json
import os
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)

import mcp_scan  # noqa: E402

PATTERNS = mcp_scan.load_patterns(os.path.join(ROOT, "patterns.json"))
FAKE_GH = "gh" + "p_" + "Zy9Xw8Vu7Ts6Rq5Po4Nm3Lk2Ji1Hg0Fe9Dc8"
FAKE_OPAQUE = "q8Lm" + "2vR7tY4wX9zK1pN6"
FAKE_PW = "Pr0d" + "Pa55w0rd-2026"


def scan(obj_or_text, path=".mcp.json"):
    raw = obj_or_text if isinstance(obj_or_text, str) else json.dumps(obj_or_text, indent=2)
    found, ok = mcp_scan.scan_config(path, raw, PATTERNS)
    return found, ok


class ScanTests(unittest.TestCase):
    def test_provider_key_in_env(self):
        found, _ = scan({"mcpServers": {"github": {"command": "npx", "env": {"GITHUB_PERSONAL_ACCESS_TOKEN": FAKE_GH}}}})
        self.assertEqual([("github", "env.GITHUB_PERSONAL_ACCESS_TOKEN", "GitHub Personal Token", "critical")],
                         [(f.server, f.where, f.kind, f.severity) for f in found])
        self.assertNotIn(FAKE_GH, found[0].redacted)

    def test_opaque_value_under_a_secret_name(self):
        found, _ = scan({"mcpServers": {"search": {"command": "npx", "env": {"BRAVE_API_KEY": FAKE_OPAQUE}}}})
        self.assertEqual(["Hardcoded credential"], [f.kind for f in found])

    def test_variable_references_are_fine(self):
        for value in ("${BRAVE_API_KEY}", "${env:BRAVE_API_KEY}", "${input:brave-key}", "$BRAVE_API_KEY",
                      "your_api_key_here", "<YOUR_KEY>", ""):
            with self.subTest(value=value):
                found, _ = scan({"mcpServers": {"s": {"command": "npx", "env": {"BRAVE_API_KEY": value}}}})
                self.assertEqual([], found)

    def test_non_secret_env_is_ignored(self):
        found, _ = scan({"mcpServers": {"s": {"command": "npx", "env": {"LOG_LEVEL": "debugverbose", "REGION": "us-east-1x"}}}})
        self.assertEqual([], found)

    def test_vscode_servers_key_and_bearer_header(self):
        found, _ = scan({"servers": {"api": {"type": "http", "url": "https://mcp.example.net/mcp",
                                              "headers": {"Authorization": "Bearer " + FAKE_OPAQUE}}}},
                        path=".vscode/mcp.json")
        self.assertEqual([("api", "headers.Authorization")], [(f.server, f.where) for f in found])

    def test_connection_string_in_args_reported_once(self):
        url = "postgresql://app:" + FAKE_PW + "@db.prod.internal:5432/app"
        found, _ = scan({"mcpServers": {"postgres": {"command": "npx", "args": ["-y", "server-postgres", url]}}})
        self.assertEqual(1, len(found))
        self.assertEqual("Connection String", found[0].kind)

    def test_flag_value_args(self):
        found, _ = scan({"mcpServers": {"s": {"command": "tool", "args": ["--api-key", FAKE_OPAQUE]}}})
        self.assertEqual(["args[1]"], [f.where for f in found])
        found, _ = scan({"mcpServers": {"s": {"command": "tool", "args": ["--token=" + FAKE_OPAQUE]}}})
        self.assertEqual(["args[0]"], [f.where for f in found])

    def test_key_in_url_query(self):
        found, _ = scan({"mcpServers": {"s": {"url": "https://mcp.example.net/sse?api_key=" + FAKE_OPAQUE}}})
        self.assertEqual(["url (?api_key=)"], [f.where for f in found])

    def test_jsonc_comments_trailing_commas_and_line_numbers(self):
        raw = ("{\n  // project servers\n  \"mcpServers\": {\n    \"search\": {\n      \"command\": \"npx\",\n"
               "      /* key below */\n      \"env\": { \"BRAVE_API_KEY\": \"" + FAKE_OPAQUE + "\", },\n    },\n  },\n}\n")
        found, ok = scan(raw)
        self.assertTrue(ok)
        self.assertEqual([7], [f.line for f in found])

    def test_allow_marker(self):
        raw = '{"mcpServers": {"s": {"command": "x", "env": {"API_KEY": "' + FAKE_OPAQUE + '"}}}} // corelink-scan:allow'
        self.assertEqual([], scan(raw)[0])

    def test_nested_config_like_gemini_settings(self):
        found, _ = scan({"theme": "dark", "mcpServers": {"s": {"command": "x", "env": {"API_TOKEN": FAKE_OPAQUE}}}},
                        path=".gemini/settings.json")
        self.assertEqual(1, len(found))

    def test_malformed_file(self):
        self.assertEqual(([], False), scan("{not json"))


class EndToEndTests(unittest.TestCase):
    def test_repo_scan_in_github_mode(self):
        with tempfile.TemporaryDirectory() as repo:
            run = lambda *a: subprocess.run(["git", *a], cwd=repo, check=True, capture_output=True)
            run("init", "-q", "-b", "main")
            os.makedirs(os.path.join(repo, ".cursor"))
            with open(os.path.join(repo, ".cursor", "mcp.json"), "w") as f:
                json.dump({"mcpServers": {"search": {"command": "npx", "env": {"BRAVE_API_KEY": FAKE_OPAQUE}}}}, f, indent=2)
            with open(os.path.join(repo, "package.json"), "w") as f:
                f.write('{"name": "x"}')
            run("add", ".")
            summary = os.path.join(repo, "..mcp-summary.md")
            output = os.path.join(repo, "..mcp-output")
            res = subprocess.run([sys.executable, os.path.join(ROOT, "mcp_scan.py"), "--github"], cwd=repo,
                                 capture_output=True, text=True,
                                 env={**os.environ, "GITHUB_STEP_SUMMARY": summary, "GITHUB_OUTPUT": output})
            self.assertEqual(1, res.returncode, res.stderr)
            self.assertIn("::error file=.cursor/mcp.json,line=", res.stdout)
            self.assertNotIn(FAKE_OPAQUE, res.stdout)
            with open(output) as f:
                self.assertIn("files=1\nfindings=1", f.read())
            with open(summary) as f:
                body = f.read()
            self.assertIn("usecorelink.com", body)
            self.assertNotIn(FAKE_OPAQUE, body)


if __name__ == "__main__":
    unittest.main()
