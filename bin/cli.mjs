#!/usr/bin/env node
import fs from "node:fs";
import readline from "node:readline";
import {
  auditEnvBundle,
  compareEnvDrift,
  generateEnvFixtures,
  getSampleEnvAudit,
  getSampleEnvDrift,
  getSampleEnvHarden,
  hardenEnvConfig,
  scanEnvDirectory,
} from "../src/envEngine.js";
import { handleMcpRequest } from "../src/mcp.js";

const args = process.argv.slice(2);

function getArg(flag, fallback = null) {
  const idx = args.indexOf(flag);
  if (idx !== -1 && args[idx + 1] && !args[idx + 1].startsWith("--")) return args[idx + 1];
  return fallback;
}

if (args.includes("--stdio")) {
  const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
  rl.on("line", async (line) => {
    const trimmed = line.trim();
    if (!trimmed) return;
    try {
      const rpc = JSON.parse(trimmed);
      const reply = await handleMcpRequest(rpc);
      if (reply !== null) process.stdout.write(`${JSON.stringify(reply)}\n`);
    } catch (err) {
      process.stdout.write(
        `${JSON.stringify({ jsonrpc: "2.0", id: null, error: { code: -32700, message: err.message } })}\n`
      );
    }
  });
} else if (args.includes("--scan-dir")) {
  const dir = getArg("--scan-dir", ".");
  const out = scanEnvDirectory(dir);
  console.log(JSON.stringify(out, null, 2));
  if (out.verdict === "BLOCK") process.exitCode = 1;
} else if (args.includes("--stdin")) {
  const text = fs.readFileSync(0, "utf8");
  const out = auditEnvBundle({ envText: text, sourceText: text });
  console.log(JSON.stringify(out, null, 2));
  if (out.verdict === "BLOCK") process.exitCode = 1;
} else if (args.includes("--audit")) {
  const target = getArg("--audit");
  const scenario = getArg("--scenario", "client_bundle_leak");
  if (args.includes("--sample") || !target) {
    console.log(JSON.stringify(getSampleEnvAudit(scenario), null, 2));
  } else {
    const text = fs.existsSync(target) ? fs.readFileSync(target, "utf8") : target;
    const out = auditEnvBundle({ envText: text, sourceText: text });
    console.log(JSON.stringify(out, null, 2));
    if (out.verdict === "BLOCK") process.exitCode = 1;
  }
} else if (args.includes("--drift")) {
  const envFile = getArg("--env");
  const exFile = getArg("--example");
  if (args.includes("--sample") || !envFile || !exFile) {
    console.log(JSON.stringify(getSampleEnvDrift("env_schema_drift"), null, 2));
  } else {
    const envText = fs.existsSync(envFile) ? fs.readFileSync(envFile, "utf8") : envFile;
    const exampleEnvText = fs.existsSync(exFile) ? fs.readFileSync(exFile, "utf8") : exFile;
    const out = compareEnvDrift({ envText, exampleEnvText });
    console.log(JSON.stringify(out, null, 2));
    if (out.verdict === "BLOCK") process.exitCode = 1;
  }
} else if (args.includes("--harden")) {
  const target = getArg("--harden");
  if (args.includes("--sample") || !target) {
    console.log(JSON.stringify(getSampleEnvHarden("client_bundle_leak"), null, 2));
  } else {
    const text = fs.existsSync(target) ? fs.readFileSync(target, "utf8") : target;
    console.log(JSON.stringify(hardenEnvConfig({ envText: text, exampleEnvText: text }), null, 2));
  }
} else if (args.includes("--fixtures")) {
  console.log(JSON.stringify(generateEnvFixtures({ scenario: getArg("--fixtures", "all") }), null, 2));
} else {
  console.log(`EnvGuard x402 CLI (https://envguard.psyverse.fun)
Usage:
  envguard-x402 --stdio
  envguard-x402 --scan-dir .
  cat .env | envguard-x402 --stdin
  envguard-x402 --audit <.env>
  envguard-x402 --audit --sample
  envguard-x402 --drift --sample
  envguard-x402 --harden --sample
  envguard-x402 --fixtures`);
}
