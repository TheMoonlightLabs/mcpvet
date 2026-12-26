import test from "node:test";
import assert from "node:assert/strict";
import worker, { auditMcpPayload, renderBadgeSvg, SAMPLES } from "../worker.js";

test("vulnerable_startup_mcp triggers critical security findings and FAIL verdict", () => {
  const report = auditMcpPayload(SAMPLES.vulnerable_startup_mcp.payload, "https://mcpvet.example");
  assert.equal(report.ok, true);
  assert.equal(report.verdict, "FAIL");
  assert.equal(report.grade, "F");
  const ids = new Set(report.findings.map((f) => f.id));
  assert.ok(ids.has("SEC-001"), "expected SEC-001");
  assert.ok(ids.has("SEC-002"), "expected SEC-002");
  assert.ok(ids.has("SEC-003"), "expected SEC-003");
  assert.ok(ids.has("SEC-004"), "expected SEC-004");
  assert.ok(ids.has("SEC-005"), "expected SEC-005");
  assert.ok(ids.has("SEC-006"), "expected SEC-006");
});

test("ambiguous_schema_mcp flags overlapping tool descriptions (SCH-001) and missing schemas", () => {
  const report = auditMcpPayload(SAMPLES.ambiguous_schema_mcp.payload);
  const ids = new Set(report.findings.map((f) => f.id));
  assert.ok(ids.has("SCH-001"), "expected SCH-001 overlap");
  assert.ok(ids.has("SCH-002"), "expected SCH-002 short desc");
  assert.ok(ids.has("SCH-003"), "expected SCH-003 missing/untyped schema");
});

test("clean_readonly_mcp scores 100 / Grade A / PASS", () => {
  const report = auditMcpPayload(SAMPLES.clean_readonly_mcp.payload);
  assert.equal(report.score, 100);
  assert.equal(report.grade, "A");
  assert.equal(report.verdict, "PASS");
  assert.equal(report.findings.length, 0);
});

test("renderBadgeSvg escapes XML injection safely", () => {
  const svg = renderBadgeSvg({ grade: "<script>", score: 95, label: "MCP<img src=x>" });
  assert.ok(!svg.includes("<script>"));
  assert.ok(!svg.includes("<img"));
  assert.ok(svg.includes("&lt;"));
});

test("Worker HTTP routes: GET /health, GET /samples, POST /api/audit, GET /badge.svg, 400 & 413", async () => {
  const hRes = await worker.fetch(new Request("https://mcpvet.dev/health"));
  assert.equal(hRes.status, 200);
  assert.equal((await hRes.json()).service, "MCPVet");

  const sRes = await worker.fetch(new Request("https://mcpvet.dev/samples"));
  assert.equal(sRes.status, 200);
  assert.ok((await sRes.json()).samples.clean_readonly_mcp);

  const aRes = await worker.fetch(
    new Request("https://mcpvet.dev/api/audit", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(SAMPLES.clean_readonly_mcp.payload)
    })
  );
  assert.equal(aRes.status, 200);
  const aJson = await aRes.json();
  assert.equal(aJson.grade, "A");

  const badRes = await worker.fetch(
    new Request("https://mcpvet.dev/api/audit", { method: "POST", body: "{not-json" })
  );
  assert.equal(badRes.status, 400);

  const bigRes = await worker.fetch(
    new Request("https://mcpvet.dev/api/audit", { method: "POST", body: "a".repeat(260 * 1024) })
  );
  assert.equal(bigRes.status, 413);

  const bRes = await worker.fetch(new Request("https://mcpvet.dev/badge.svg?grade=A&score=98"));
  assert.equal(bRes.status, 200);
  assert.ok(bRes.headers.get("content-type").includes("image/svg+xml"));
});

test("SCH-003 catches missing inputSchema.type=object and dangling required fields", () => {
  const res = auditMcpPayload({
    tools: [
      {
        name: "bad_schema_tool",
        description: "A sufficiently long description for testing schema validation.",
        inputSchema: {
          properties: { query: { type: "string" } },
          required: ["query", "nonexistent_param"],
          additionalProperties: false,
        },
      },
    ],
  });
  const sch003 = res.findings.filter((f) => f.id === "SCH-003");
  assert.ok(sch003.some((f) => f.title.includes("Non-object inputSchema.type")));
  assert.ok(sch003.some((f) => f.title.includes("Dangling required field")));
});
