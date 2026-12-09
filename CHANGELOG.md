# Changelog

All notable changes to this project are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project
uses [Semantic Versioning](https://semver.org/).

## [0.1.0] - 2026-12-09

The first release.

### Added

- `mcp-firewall run`, a stdio proxy that sits between an MCP client and an
  MCP server it launches, and logs, inspects and enforces a policy on every
  message in both directions.
- Policy files in TOML with per-tool modes (`allow`, `ask`, `deny`,
  `log-only`), tool name allow and deny lists, and argument rules for paths,
  regular expressions and sizes.
- Refused calls are answered with a JSON-RPC error (code `-32001`) that
  carries the request's id; refused notifications are dropped and logged.
- Scanning of tool definitions, server instructions, tool results and
  resource contents for injected instructions, and of tool arguments for
  credentials and `agent-tripwire` honeytokens.
- Optional redaction of credentials from tool results before the agent
  sees them.
- Tool list pinning: the proxy hashes the tool list, reports which tools
  changed, and can refuse a list that does not match a pinned digest.
- An append-only JSONL audit log with credentials redacted, and
  `mcp-firewall audit` to summarise it, with `--json` and a `--fail-on`
  exit code for CI.
- `mcp-firewall check-policy` to validate a policy before using it.
- Prebuilt binaries for macOS (arm64, x86_64), Linux (x86_64, aarch64) and
  Windows (x86_64).

[0.1.0]: https://github.com/notzenco/mcp-firewall/releases/tag/v0.1.0
