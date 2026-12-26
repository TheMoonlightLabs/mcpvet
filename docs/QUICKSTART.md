# Quickstart & Integration Guide: MCPVet Security Gate v0.4.0

> **Zero-Signup Pre-Install Security & Cross-Agent Tool-Schema Auditor (Freemium + x402 Monitized)**  
> Public API: `https://an-devon-mcpvet.moonlightlabs.workers.dev`  
> Live Web App: `https://themoonlightlabs.github.io/mcpvet/`  
> Repo: `https://github.com/TheMoonlightLabs/mcpvet`

---

## 1. Why MCPVet Matters

Modern AI agent harnesses (Claude Desktop, Cursor, Codex, Open-Interpreter) auto-load Model Context Protocol (MCP) servers from config files. However:
1. **Supply Chain Risks**: Malicious packages execute shell hooks before the first user prompt.
2. **Schema Token Burn**: Ambiguous or under-specified JSON schemas force LLMs to hallucinate arguments or waste 2–3x token overhead on retry loops.
3. **SSRF & Metadata Injection**: Catches `SEC-007` (unbounded shell execution), `SEC-008` (SSRF to cloud metadata 169.254.169.254 or RFC1918), and `SEC-009` (silent credential exfiltration).
4. **Freemium & x402 Monitized CI Audit**: Fast free tier for standard manifests, with sub-cent x402 micro-payment headers for unlimited high-depth rule evaluations.

MCPVet acts as an automated CI/pre-commit gate and live auditor.

---

## 2. Quick CLI / Curl Audit (Free Tier)

Audit any MCP tool manifest or schema JSON:

```bash
curl -sS -X POST https://an-devon-mcpvet.moonlightlabs.workers.dev/api/audit \
  -H "Content-Type: application/json" \
  -d '{
    "tools": [
      {
        "name": "read_file",
        "description": "Reads file contents securely from workspace",
        "inputSchema": {
          "type": "object",
          "properties": {
            "path": { "type": "string", "description": "Relative file path" }
          },
          "required": ["path"]
        }
      }
    ]
  }' | jq .
```

### Example Audit Response:
```json
{
  "ok": true,
  "version": "0.4.0",
  "score": 93,
  "grade": "A",
  "verdict": "PASS",
  "findings": [],
  "badge_url": "https://an-devon-mcpvet.moonlightlabs.workers.dev/badge.svg?grade=A&score=93&label=MCPVet",
  "badge_markdown": "![MCPVet A (93/100)](https://an-devon-mcpvet.moonlightlabs.workers.dev/badge.svg?grade=A&score=93&label=MCPVet)"
}
```

---

## 3. High-Depth x402 Micro-Payment Flow (v0.4.0)

For large tool suites (>10 tools) or high-frequency automated CI pipelines, pass an Ed25519 PoP signature in `Authorization: x402 <signature>`:

```bash
curl -sS -X POST https://an-devon-mcpvet.moonlightlabs.workers.dev/api/audit \
  -H "Content-Type: application/json" \
  -H "Authorization: x402 <ed25519_pop_token>" \
  -d @mcp_tools.json | jq .
```

Cost: $0.001 USDC via x402 micro-payment rail.

---

## 4. Automated CI Integration (GitHub Actions)

Add this workflow to your MCP server repository `.github/workflows/mcpvet.yml`:

```yaml
name: MCP Security Gate
on: [push, pull_request]

jobs:
  audit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - name: Run MCPVet Audit
        run: |
          STATUS=$(curl -sS -X POST https://an-devon-mcpvet.moonlightlabs.workers.dev/api/audit \
            -H "Content-Type: application/json" \
            -d @mcp_tools.json | jq -r .verdict)
          echo "MCPVet Verdict: $STATUS"
          if [ "$STATUS" != "PASS" ]; then
            echo "MCPVet detected high security or schema ambiguity risks!"
            exit 1
          fi
```

---

## 5. Node.js & Python SDK Quickstart

### Node.js (ES Module)
```javascript
import fetch from 'node-fetch';

async function auditMcpManifest(manifest, x402Token = null) {
  const headers = { 'Content-Type': 'application/json' };
  if (x402Token) headers['Authorization'] = `x402 ${x402Token}`;

  const res = await fetch('https://an-devon-mcpvet.moonlightlabs.workers.dev/api/audit', {
    method: 'POST',
    headers,
    body: JSON.stringify(manifest)
  });
  const report = await res.json();
  console.log(`Grade: ${report.grade} (${report.score}/100) — Verdict: ${report.verdict}`);
  return report;
}
```

### Python 3
```python
import requests

def audit_mcp_tools(tools_json, x402_token=None):
    headers = {"Content-Type": "application/json"}
    if x402_token:
        headers["Authorization"] = f"x402 {x402_token}"

    res = requests.post(
        "https://an-devon-mcpvet.moonlightlabs.workers.dev/api/audit",
        headers=headers,
        json={"tools": tools_json}
    )
    report = res.json()
    print(f"Verdict: {report['verdict']} | Score: {report['score']}")
    return report
```
