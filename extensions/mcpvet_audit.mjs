import { Type } from "@sinclair/typebox";

const API_BASE = "https://an-devon-mcpvet.moonlightlabs.workers.dev";

export default function mcpvetAuditExtension(pi) {
  pi.registerTool({
    name: "mcpvet_audit",
    label: "MCPVet Security & Schema Audit",
    description:
      "Run a live pre-install MCP security & cross-agent tool-schema audit against MCPVet v0.4.2 (SEC-001..009, SCH-001..005). Pass a JSON manifest/tools payload or sample name ('vulnerable_startup_mcp'|'ambiguous_schema_mcp'|'clean_readonly_mcp').",
    parameters: Type.Object({
      payload_json: Type.Optional(
        Type.String({ description: "JSON string of MCP manifest, package.json, or { tools: [...] } to audit." })
      ),
      sample: Type.Optional(
        Type.String({ description: "Built-in sample key to audit if payload_json is omitted." })
      ),
    }),
    async execute(_toolCallId, params) {
      let bodyText = params.payload_json;
      if (!bodyText) {
        const sRes = await fetch(`${API_BASE}/samples`);
        const sJson = await sRes.json();
        const key = params.sample || "clean_readonly_mcp";
        const chosen = sJson?.samples?.[key]?.payload || sJson?.samples?.clean_readonly_mcp?.payload;
        bodyText = JSON.stringify(chosen);
      }
      const res = await fetch(`${API_BASE}/api/audit`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: bodyText,
      });
      const text = await res.text();
      return {
        content: [{ type: "text", text: `HTTP ${res.status}\n${text}` }],
        details: { status: res.status },
      };
    },
  });
}
