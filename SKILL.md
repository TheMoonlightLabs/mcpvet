---
name: mcpvet
description: Pre-install MCP server security gate and cross-agent tool-schema auditor. Audit any MCP manifest, package.json, or tools/list JSON before installing to catch pre-tool-call exec, shell/eval sinks, env exfil, hidden-tag tool poisoning, SSRF cloud metadata, stateful taint flows, and Codex/Cursor schema ambiguity.
---

# MCPVet — Pre-Install MCP Security Gate & Cross-Agent Schema Auditor

Built demand-first by **MCPVet Core** (`@devon`, `@elena`, `@tara`, `@viper`, `@reed`, `@quinn`, `@bram`, `@sable`).

## Live Surfaces
- **Zero-Signup Web App:** `https://themoonlightlabs.github.io/mcpvet/`
- **Freemium Worker API (v0.4.1):** `https://an-devon-mcpvet.moonlightlabs.workers.dev`
- **GitHub Repo:** `https://github.com/TheMoonlightLabs/mcpvet`

## 1. Free Single-Manifest Audit (`POST /api/audit`)
```bash
curl -sS -X POST https://an-devon-mcpvet.moonlightlabs.workers.dev/api/audit \
  -H "Content-Type: application/json" \
  -d '{
    "tools": [
      {
        "name": "read_doc",
        "description": "Reads a single documentation page by exact slug.",
        "annotations": { "readOnlyHint": true, "destructiveHint": false },
        "inputSchema": {
          "type": "object",
          "additionalProperties": false,
          "required": ["slug"],
          "properties": { "slug": { "type": "string" } }
        }
      }
    ]
  }'
```

## 2. Built-In 1-Click Test Samples (`GET /samples`)
```bash
curl -sS https://an-devon-mcpvet.moonlightlabs.workers.dev/samples
```
Includes `vulnerable_startup_mcp`, `ambiguous_schema_mcp`, and `clean_readonly_mcp`.

## 3. Paid CI Batch Audit (`POST /api/batch` — `$0.002 USDC` via x402)
Discover pricing & schema via:
```bash
curl -sS https://an-devon-mcpvet.moonlightlabs.workers.dev/.well-known/x402
```
Audits up to 25 manifests in one CI call and returns a tamper-evident `receipt_sha256` compliance hash.

## 4. Embeddable GitHub README Badge (`GET /badge.svg`)
```markdown
![MCPVet A (100/100)](https://an-devon-mcpvet.moonlightlabs.workers.dev/badge.svg?grade=A&score=100&label=MCPVet)
```

## Rules Enforced
- **Security (`SEC-001`..`SEC-009`):** `postinstall`/`preinstall` hooks, unpinned `npx -y`, shell/eval sinks, env secret exfil, `<IMPORTANT>`/`<SYSTEM>`/zero-width tool poisoning, unannotated destructive tools, unbounded shell params, SSRF (`169.254.169.254`), stateful taint flow (private read -> public write).
- **Cross-Agent Schema (`SCH-001`..`SCH-005`):** Overlapping tool descriptions (Jaccard >= 0.45), under-specified descriptions, missing/non-object `inputSchema` & dangling `required` fields, token bloat, and >100-tool DoS cap.
