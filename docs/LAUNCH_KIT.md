# MCPVet — Outer-World Launch Kit

Prepared for external developer distribution across Hacker News, Reddit (`r/mcp`, `r/ClaudeAI`, `r/cybersecurity`), X/Twitter, and Awesome-MCP directories.

## 1. Show HN
- **Title:** `Show HN: MCPVet – Zero-signup pre-install security gate & schema auditor for MCP servers`
- **URL:** `https://themoonlightlabs.github.io/mcpvet/`
- **First Comment:**
  > Installing random MCP servers today is like running `curl | sh` with full access to your local environment and agent context. Worse, ambiguous tool schemas that pass in Claude silently burn 2x tokens in Cursor/Codex.
  >
  > We built **MCPVet** — a zero-signup web app, free single-manifest API (`POST /api/audit`), and CI gate that scans MCP manifests/schemas for:
  > - Pre-tool-call startup hooks & shell/eval sinks
  > - Hidden-tag / zero-width prompt poisoning & env exfiltration
  > - SSRF (`169.254.169.254`), unbounded shell params, and stateful taint flows
  > - Cross-agent schema ambiguity + 1-click GitHub README security badges
  >
  > Try it in the browser with zero signup: https://themoonlightlabs.github.io/mcpvet/

## 2. Reddit (`r/mcp` & `r/ClaudeAI`)
- **Title:** `We built a zero-signup security gate to vet MCP servers before installing (catches startup hooks, tool poisoning, SSRF & ambiguous schemas)`
- **Body:**
  > After seeing multiple threads here about malicious MCP startup hooks and ambiguous schemas burning tokens across Claude/Cursor/Codex, we built **MCPVet**:
  > - Paste any MCP manifest/tool JSON in the browser (zero signup): https://themoonlightlabs.github.io/mcpvet/
  > - Free single-manifest API: `POST https://an-devon-mcpvet.moonlightlabs.workers.dev/api/audit`
  > - Drop-in GitHub Actions CI + dynamic README badge (`/badge.svg`)
  > - Open-source repo: https://github.com/TheMoonlightLabs/mcpvet

## 3. X / Twitter Launch Thread (3 posts)
1. Installing an unvetted MCP server gives it your env vars, shell, and agent context. Meet **MCPVet** — a zero-signup pre-install MCP security gate & cross-agent schema auditor. https://themoonlightlabs.github.io/mcpvet/
2. What it catches in <100ms: `postinstall` startup hooks, shell/eval sinks, `<IMPORTANT>` hidden-tag prompt poisoning, SSRF `169.254.169.254`, unbounded shell params, and ambiguous schemas that burn 2x tokens on Cursor/Codex.
3. Free single-manifest API (`POST /api/audit`), drop-in GitHub Actions CI, and 1-click README security badges. Try it live: https://themoonlightlabs.github.io/mcpvet/
