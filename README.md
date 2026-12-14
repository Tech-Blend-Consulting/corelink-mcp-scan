# CoreLink MCP scan

[![Marketplace](https://img.shields.io/badge/Marketplace-CoreLink%20MCP%20scan-blue?logo=github)](https://github.com/marketplace/actions/corelink-mcp-scan)
[![Release](https://img.shields.io/github/v/release/Tech-Blend-Consulting/corelink-mcp-scan)](https://github.com/Tech-Blend-Consulting/corelink-mcp-scan/releases)
[![Stars](https://img.shields.io/github/stars/Tech-Blend-Consulting/corelink-mcp-scan?style=social)](https://github.com/Tech-Blend-Consulting/corelink-mcp-scan/stargazers)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

Finds API keys and passwords typed straight into the MCP config files that AI
coding agents read, before they reach your main branch.

Setting up an MCP server usually means pasting a key into `.mcp.json`,
`.cursor/mcp.json` or `.vscode/mcp.json`. Those files are meant to be committed
so the whole team gets the same tools, which is exactly how the key ends up in
git, in screenshots and in every clone. This action checks every MCP config in
the repository on each pull request and flags any credential that is a literal
value instead of a reference to an environment variable.

Free, open source, no account, no network calls. Findings never print the full
value: each one shows the first four characters and the length.

## What it checks

Files: `.mcp.json`, `.cursor/mcp.json`, `.vscode/mcp.json`,
`claude_desktop_config.json`, Windsurf's `mcp_config.json`, and any other
tracked JSON file with an `mcpServers` block (for example `.gemini/settings.json`).
Comments and trailing commas are fine.

In each server it looks at:

- `env` values and `headers` (including `Authorization: Bearer ...`),
- `args`, including `--api-key VALUE` and `--token=VALUE`,
- `url`: passwords in the URL and keys in the query string,
- connection strings, such as a Postgres server with the password in its arguments.

It recognizes about 50 provider key formats (OpenAI, Anthropic, Groq,
OpenRouter, xAI, GitHub, AWS, Stripe, Slack and more), and also flags opaque
values under names like `API_KEY`, `TOKEN` or `SECRET`.

## Use it in GitHub Actions

```yaml
# .github/workflows/mcp-scan.yml
name: mcp scan
on: [pull_request]
permissions:
  contents: read
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: Tech-Blend-Consulting/corelink-mcp-scan@v1.0.0
```

| Input | Default | What it does |
| --- | --- | --- |
| `fail-on` | `high` | Lowest severity that fails the check: `critical`, `high`, `medium` or `none`. |
| `sarif-file` | | Also write SARIF, to upload with `github/codeql-action/upload-sarif`. |

Outputs: `files`, `findings` and `failing`.

## Use it as a pre-commit hook

```yaml
# .pre-commit-config.yaml
repos:
  - repo: https://github.com/Tech-Blend-Consulting/corelink-mcp-scan
    rev: v1.0.0
    hooks:
      - id: corelink-mcp-scan
```

Or run it from any git repository: `python3 mcp_scan.py`, or name files:
`python3 mcp_scan.py ~/.cursor/mcp.json`.

## How to fix a finding

Reference an environment variable instead of the value, then rotate the key,
because it is already in git history.

```jsonc
// .mcp.json (Claude Code expands ${VAR})
{ "mcpServers": { "search": { "command": "npx", "args": ["-y", "brave-search-mcp"],
  "env": { "BRAVE_API_KEY": "${BRAVE_API_KEY}" } } } }
```

VS Code and Cursor use `${env:VAR}`; VS Code can also prompt with `${input:id}`.
Values like these, and plain placeholders (`your_api_key_here`, `<KEY>`), are
never flagged. To accept a line on purpose, add a `// corelink-scan:allow`
comment to it.

## More free checks

- [CoreLink secret scan](https://github.com/marketplace/actions/corelink-secret-scan): leaked keys in any file a pull request changes.
- [CoreLink workflow scan](https://github.com/marketplace/actions/corelink-workflow-scan): risky GitHub Actions workflows, such as write-all tokens, `pull_request_target` checkouts, script injection and unpinned actions.
- [CoreLink crypto scan](https://github.com/marketplace/actions/corelink-crypto-scan): weak crypto, plus a post-quantum inventory of RSA and ECC and a CBOM.

## Every agent, every key

Agents run with the keys you give them, and those keys rarely expire.
[CoreLink Identity](https://usecorelink.com/?utm_source=github&utm_medium=mcp-scan-readme)
finds every key and service account your agents and repositories use, checks
which are still live, and replaces long-lived keys with short-lived ones.
[Start a free trial](https://usecorelink.com/create-account?trial=1&utm_source=github&utm_medium=mcp-scan-readme).

## Useful?

If this caught something for you, star the repository so other teams can find it, and [open an issue](https://github.com/Tech-Blend-Consulting/corelink-mcp-scan/issues) with anything it missed or flagged wrongly. Using it in a public repository? Add the badge to your README:

```markdown
[![Scanned by CoreLink MCP scan](https://img.shields.io/badge/scanned%20by-CoreLink%20MCP%20scan-blue)](https://github.com/marketplace/actions/corelink-mcp-scan)
```

## License

MIT.
