import { CANONICAL_URL, PRICING, SERVICE_ID, SERVICE_NAME, SERVICE_VERSION } from "./config.js";
import {
  auditEnvBundle,
  compareEnvDrift,
  getSampleEnvAudit,
  getSampleEnvDrift,
  getSampleEnvHarden,
  hardenEnvConfig,
  validateEnvInput,
} from "./envEngine.js";
import { buildPaymentRequiredBody, extractPaymentHeader, verifyAndSettleX402 } from "./x402.js";

const TOOL_LIST = [
  {
    name: "audit_env_bundle",
    description:
      "Deterministic firewall auditing dotenv configs, example templates, NEXT_PUBLIC_/VITE_ client-bundle leaks, fallback secrets, 'use client' reads, Dockerfile ARG/ENV & gitignore rules.",
    annotations: {
      title: "Dotenv & Client-Bundle Secret Firewall",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
    inputSchema: {
      type: "object",
      additionalProperties: false,
      properties: {
        envText: { type: "string", maxLength: 524288, description: "Contents of dotenv or local env config" },
        exampleEnvText: { type: "string", maxLength: 524288, description: "Contents of example env template" },
        sourceText: { type: "string", maxLength: 524288, description: "Client or server source snippet reading env vars" },
        dockerfileText: { type: "string", maxLength: 524288, description: "Optional Dockerfile text" },
        gitignoreText: { type: "string", maxLength: 524288, description: "Optional gitignore text" },
        sample: { type: "boolean", description: "Return calibrated NEXT_PUBLIC_ secret leak sample" },
      },
    },
  },
  {
    name: "check_env_drift",
    description:
      "3-way env schema comparator detecting missing keys across dotenv config, example templates, and code process.env/import.meta.env references plus unmasked template secrets.",
    annotations: {
      title: "3-Way Env Schema Drift Gate",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
    inputSchema: {
      type: "object",
      additionalProperties: false,
      properties: {
        envText: { type: "string", maxLength: 524288, description: "Contents of runtime dotenv config" },
        exampleEnvText: { type: "string", maxLength: 524288, description: "Contents of example env template" },
        sourceText: { type: "string", maxLength: 524288, description: "Application code reading env variables" },
        sample: { type: "boolean", description: "Return calibrated env schema drift sample" },
      },
    },
  },
  {
    name: "harden_env_config",
    description:
      "Sanitize leaked example env templates, compile hardened gitignore rules & emit a zero-dependency Node.js runtime env validator.",
    annotations: {
      title: "Deterministic Env Sanitizer & Boot Validator",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
    inputSchema: {
      type: "object",
      additionalProperties: false,
      properties: {
        envText: { type: "string", maxLength: 524288, description: "Contents of runtime dotenv config" },
        exampleEnvText: { type: "string", maxLength: 524288, description: "Contents of example env template" },
        sourceText: { type: "string", maxLength: 524288, description: "Application source snippet" },
        gitignoreText: { type: "string", maxLength: 524288, description: "Current gitignore text" },
        sample: { type: "boolean", description: "Return calibrated hardened env output sample" },
      },
    },
  },
  {
    name: "get_envguard_health",
    description: "Check EnvGuard x402 service health, Base USDC treasury address & deterministic secret rule engine status.",
    annotations: {
      title: "EnvGuard Service Health",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
    inputSchema: {
      type: "object",
      additionalProperties: false,
      properties: {},
    },
  },
];

export const MCP_TOOLS = TOOL_LIST;

function jsonRpcResult(id, result) {
  return { jsonrpc: "2.0", id: id ?? null, result };
}

function jsonRpcError(id, code, message) {
  return { jsonrpc: "2.0", id: id ?? null, error: { code, message } };
}

async function runWithOptionalX402({ headers, baseUrl, pathname, amountAtomic, description, runner }) {
  const paymentPayload = extractPaymentHeader(headers);
  if (paymentPayload) {
    const resourceUrl = `${baseUrl}${pathname}`;
    const settled = await verifyAndSettleX402({ paymentPayload, amountAtomic, resourceUrl, description });
    if (!settled.ok) {
      return {
        isError: true,
        content: [{ type: "text", text: JSON.stringify(buildPaymentRequiredBody({ amountAtomic, resourceUrl, description })) }],
      };
    }
  }
  const out = await runner();
  return { content: [{ type: "text", text: JSON.stringify(out, null, 2) }] };
}

export async function handleMcpRequest(rpc, { baseUrl = CANONICAL_URL, headers = {} } = {}) {
  if (!rpc || typeof rpc !== "object") return jsonRpcError(null, -32600, "Invalid JSON-RPC request");
  const { id, method, params } = rpc;

  if (method === "notifications/initialized" || method === "notifications/cancelled") {
    return null;
  }
  if (method === "initialize") {
    return jsonRpcResult(id, {
      protocolVersion: "2024-11-05",
      capabilities: { tools: {} },
      serverInfo: { name: SERVICE_ID, title: SERVICE_NAME, version: SERVICE_VERSION },
    });
  }
  if (method === "ping") return jsonRpcResult(id, {});
  if (method === "tools/list") return jsonRpcResult(id, { tools: TOOL_LIST });

  if (method === "tools/call") {
    const name = params?.name;
    const args = params?.arguments || {};

    if (name === "get_envguard_health") {
      return jsonRpcResult(id, {
        content: [{ type: "text", text: JSON.stringify({ ok: true, service: SERVICE_ID, version: SERVICE_VERSION, canonicalUrl: CANONICAL_URL, tools: TOOL_LIST.length }, null, 2) }],
      });
    }

    if (name === "audit_env_bundle") {
      const err = validateEnvInput(args);
      if (err) return jsonRpcError(id, -32602, err);
      const res = await runWithOptionalX402({
        headers,
        baseUrl,
        pathname: "/api/env/audit",
        amountAtomic: PRICING.auditAtomic,
        description: "Dotenv, Client-Bundle Leak & Dockerfile Secret Firewall ($0.002 Base USDC)",
        runner: async () => (args.sample ? getSampleEnvAudit("client_bundle_leak") : auditEnvBundle(args)),
      });
      return jsonRpcResult(id, res);
    }

    if (name === "check_env_drift") {
      const err = validateEnvInput(args);
      if (err) return jsonRpcError(id, -32602, err);
      const res = await runWithOptionalX402({
        headers,
        baseUrl,
        pathname: "/api/env/drift",
        amountAtomic: PRICING.driftAtomic,
        description: "3-Way .env vs .env.example & Code Drift Comparator ($0.003 Base USDC)",
        runner: async () => (args.sample ? getSampleEnvDrift("env_schema_drift") : compareEnvDrift(args)),
      });
      return jsonRpcResult(id, res);
    }

    if (name === "harden_env_config") {
      const err = validateEnvInput(args);
      if (err) return jsonRpcError(id, -32602, err);
      const res = await runWithOptionalX402({
        headers,
        baseUrl,
        pathname: "/api/env/harden",
        amountAtomic: PRICING.hardenAtomic,
        description: "Deterministic .env Sanitizer & Boot Guard Compiler ($0.003 Base USDC)",
        runner: async () => (args.sample ? getSampleEnvHarden("client_bundle_leak") : hardenEnvConfig(args)),
      });
      return jsonRpcResult(id, res);
    }

    return jsonRpcError(id, -32601, `Unknown tool: ${name}`);
  }

  return jsonRpcError(id, -32601, `Method not found: ${method}`);
}
