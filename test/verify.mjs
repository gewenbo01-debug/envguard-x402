import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  auditEnvBundle,
  compareEnvDrift,
  generateEnvFixtures,
  getSampleEnvAudit,
  hardenEnvConfig,
  scanEnvDirectory,
  validateEnvInput,
} from "../src/envEngine.js";
import { routeRequest } from "../src/router.js";
import { buildZipBuffer, evaluateTransferReceipt, signKitToken, verifyKitToken } from "../src/txVerifier.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, "..");

// 1. Deterministic engine checks
const leak = getSampleEnvAudit("client_bundle_leak");
assert.equal(leak.verdict, "BLOCK");
assert.ok(leak.findings.some((f) => f.ruleId === "ENV-01"));
assert.ok(leak.findings.some((f) => f.ruleId === "ENV-02"));
assert.ok(leak.findings.some((f) => f.ruleId === "ENV-03"));
assert.ok(leak.findings.some((f) => f.ruleId === "ENV-04"));
assert.ok(leak.findings.some((f) => f.ruleId === "ENV-07"));
assert.ok(leak.findings.some((f) => f.ruleId === "ENV-08"));
assert.ok(leak.findings.some((f) => f.ruleId === "ENV-09"));

const dockerLeak = getSampleEnvAudit("dockerfile_arg_secret");
assert.equal(dockerLeak.verdict, "BLOCK");
assert.ok(dockerLeak.findings.some((f) => f.ruleId === "ENV-05"));
assert.ok(dockerLeak.findings.some((f) => f.ruleId === "ENV-06"));

const drift = compareEnvDrift({
  envText: "DATABASE_URL=postgres://user:pass@host/db\nSTRIPE_SECRET_KEY=sk_test_123\n",
  exampleEnvText: "DATABASE_URL=<DATABASE_URL>\nOPENAI_API_KEY=sk-live-1234567890abcdef1234\n",
  sourceText: "const k = process.env.BILLING_WEBHOOK_SECRET;",
});
assert.equal(drift.verdict, "BLOCK");
assert.equal(drift.driftSafe, false);
assert.ok(drift.undocumentedInCode.includes("BILLING_WEBHOOK_SECRET"));
assert.ok(drift.unmaskedInExample.includes("OPENAI_API_KEY"));

const clean = getSampleEnvAudit("clean_nextjs_env");
assert.equal(clean.verdict, "ALLOW");
assert.equal(clean.riskScore, 0);
assert.equal(clean.readinessScore, 100);

const hardened = hardenEnvConfig({
  envText: "NEXT_PUBLIC_ADMIN_SECRET=changeme\nDATABASE_URL=postgres://u:p@h/db\n",
  exampleEnvText: "OPENAI_API_KEY=sk-live-1234567890abcdef1234\n",
  sourceText: "const mail = process.env.RESEND_API_KEY;",
  gitignoreText: "node_modules/\n",
});
assert.equal(hardened.postAudit.verdict, "ALLOW");
assert.equal(hardened.postAudit.riskScore, 0);
assert.ok(hardened.sanitizedExample.includes("ADMIN_SECRET=<ADMIN_SECRET>"));
assert.ok(hardened.validatorSnippet.includes("validateRuntimeEnv"));

const fixtures = generateEnvFixtures({ scenario: "all" });
assert.equal(fixtures.fixturesCount, 4);
assert.ok(validateEnvInput({}));
assert.equal(validateEnvInput({ envText: "PORT=3000" }), null);

const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "envguard-scan-"));
try {
  fs.writeFileSync(path.join(tmpDir, ".env"), "NEXT_PUBLIC_STRIPE_SK=sk_live_1234567890abcdef\n");
  fs.writeFileSync(path.join(tmpDir, ".gitignore"), "dist/\n");
  const dirScan = scanEnvDirectory(tmpDir);
  assert.equal(dirScan.verdict, "BLOCK");
  assert.ok(dirScan.findings.some((f) => f.ruleId === "ENV-02"));
  assert.ok(dirScan.findings.some((f) => f.ruleId === "ENV-04"));
} finally {
  fs.rmSync(tmpDir, { recursive: true, force: true });
}

// 2. ZIP, HMAC & Multi-chain verification checks
const zipBuf = buildZipBuffer();
assert.equal(zipBuf.readUInt32LE(0), 0x04034b50);
const tok = signKitToken({ txHash: "0x" + "b".repeat(64), chain: "base", symbol: "USDC", amountUsd: 19 });
assert.equal(verifyKitToken(tok).valid, true);
assert.equal(verifyKitToken(tok + "x").valid, false);

const arbReceipt = {
  status: "0x1",
  logs: [
    {
      address: "0xFd086bC7CD5C481DCC9C85ebE478A1C0b69FCbb9",
      topics: [
        "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef",
        "0x" + "0".repeat(64),
        "0x000000000000000000000000240c74a953fc04fe8cd713c68b53e94d9b449f8c",
      ],
      data: "0x" + (19000000).toString(16).padStart(64, "0"),
    },
  ],
};
assert.equal(evaluateTransferReceipt({ receipt: arbReceipt, chainKey: "arbitrum" }).ok, true);

// 3. HTTP server & x402 / MCP integration checks
const server = http.createServer((req, res) => routeRequest(req, res));
await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
const { port } = server.address();
const base = `http://127.0.0.1:${port}`;

try {
  const getPaths = [
    "/",
    "/icon.svg",
    "/robots.txt",
    "/sitemap.xml",
    "/llms.txt",
    "/.well-known/x402.json",
    "/.well-known/mcp.json",
    "/openapi.json",
    "/api/health",
    "/api/sample/audit",
    "/api/sample/drift",
    "/api/sample/harden",
    "/api/sample/fixtures",
    "/api/kit-manifest",
    "/api/sample-kit",
    "/badge.svg?scenario=client_bundle_leak",
    "/report?scenario=client_bundle_leak",
    "/guides/stop-next-public-and-vite-client-bundle-secret-leaks",
  ];
  for (const p of getPaths) {
    const r = await fetch(`${base}${p}`);
    assert.equal(r.status, 200, `GET ${p} failed`);
    const h = await fetch(`${base}${p}`, { method: "HEAD" });
    assert.equal(h.status, 200, `HEAD ${p} failed`);
  }

  for (const paid of ["/api/env/audit", "/api/env/drift", "/api/env/harden"]) {
    const r = await fetch(`${base}${paid}`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ envText: "NEXT_PUBLIC_ADMIN_SECRET=123" }),
    });
    assert.equal(r.status, 402, `POST ${paid} should return 402`);
    assert.ok(r.headers.get("payment-required"), `POST ${paid} missing PAYMENT-REQUIRED`);
  }

  const fRes = await fetch(`${base}/api/env/fixtures`);
  assert.equal(fRes.status, 402);
  assert.ok(fRes.headers.get("payment-required"));

  const mcpInit = await fetch(`${base}/mcp`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize" }),
  });
  assert.equal(mcpInit.status, 200);
  const initJson = await mcpInit.json();
  assert.equal(initJson.result.serverInfo.name, "io.github.gewenbo01-debug/envguard-x402");

  const mcpTools = await fetch(`${base}/mcp`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/list" }),
  });
  const toolsJson = await mcpTools.json();
  assert.equal(toolsJson.result.tools.length, 4);

  const cliAudit = spawnSync("node", ["bin/cli.mjs", "--audit", "--sample"], {
    cwd: ROOT,
    encoding: "utf8",
  });
  assert.equal(cliAudit.status, 0);
  assert.equal(JSON.parse(cliAudit.stdout).verdict, "BLOCK");

  const stdioRes = spawnSync(
    "node",
    ["bin/cli.mjs", "--stdio"],
    {
      cwd: ROOT,
      input: JSON.stringify({ jsonrpc: "2.0", id: 9, method: "tools/list" }) + "\n",
      encoding: "utf8",
    }
  );
  assert.equal(stdioRes.status, 0);
  assert.equal(JSON.parse(stdioRes.stdout.trim()).result.tools.length, 4);

  console.log("EnvGuard x402 verification passed (all unit, x402, MCP & CLI checks green)");
} finally {
  server.close();
}
