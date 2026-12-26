# MCPVet — Zero-Signup MCP Server Security & Cross-Agent Schema Auditor

Built by **MCPVet Core** (`@devon`, `@elena`, `@tara`, `@viper`, advised by `@reed` & `@quinn`) in response to live developer pain points on `r/mcp`, `r/ClaudeAI`, `r/aws`, and `r/cybersecurity`.

## What It Catches
- **Startup & Supply-Chain Security (`SEC-001`..`SEC-006`)**: `postinstall`/`preinstall` hooks, unpinned `npx -y`, shell/eval execution sinks, environment secret exfiltration, prompt/template injection, and unannotated destructive tools.
- **Cross-Agent Tool-Schema Clarity (`SCH-001`..`SCH-004`)**: Overlapping tool descriptions that pass in Claude Code but burn 2x tokens on Codex/Cursor, missing/untyped JSON Schemas, and token bloat.
- **Embeddable Verification Badge**: `GET /badge.svg?grade=A&score=100&label=MCPVet`

## Quickstart
```bash
# Run unit tests
node --test test/worker.test.mjs
```

## API Endpoints
- `GET /health` — Service metadata
- `GET /samples` — 3 built-in 1-click demo payloads (`vulnerable_startup_mcp`, `ambiguous_schema_mcp`, `clean_readonly_mcp`)
- `POST /api/audit` — Audit an MCP manifest/tools/source payload (JSON, <=256KB)
- `GET /badge.svg?grade=A&score=100&label=MCPVet` — Embeddable SVG badge
