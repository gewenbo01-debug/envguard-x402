import {
  BASE_USDC_ADDRESS,
  CANONICAL_URL,
  ENVGUARD_GUIDES,
  GITHUB_REPO_URL,
  HUB_URL,
  PAYMENT_PORTAL,
  PAY_TO_ADDRESS,
  PRICING,
  SERVICE_ID,
  SERVICE_NAME,
  SERVICE_VERSION,
} from "./config.js";
import { generateEnvFixtures, getSampleEnvAudit, getSampleEnvDrift, getSampleEnvHarden } from "./envEngine.js";

function buildAccept(amountAtomic, description, resourceUrl) {
  return [
    {
      scheme: "exact",
      network: "eip155:8453",
      amount: String(amountAtomic),
      asset: BASE_USDC_ADDRESS,
      payTo: PAY_TO_ADDRESS,
      maxTimeoutSeconds: 120,
      extra: {
        name: "USD Coin",
        version: "2",
        resource: resourceUrl,
        description,
      },
    },
  ];
}

export function buildX402Catalog(baseUrl = CANONICAL_URL) {
  const endpoints = [
    {
      method: "POST",
      url: `${baseUrl}/api/env/audit`,
      pricing: "$0.002 USDC (Base)",
      description:
        "Deterministic .env, NEXT_PUBLIC_/VITE_ client-bundle secret leak, fallback key, .gitignore & Dockerfile ARG firewall ($0.002 Base USDC)",
      accepts: buildAccept(
        PRICING.auditAtomic,
        "Dotenv, Client-Bundle Leak & Dockerfile Secret Firewall ($0.002 Base USDC)",
        `${baseUrl}/api/env/audit`
      ),
    },
    {
      method: "POST",
      url: `${baseUrl}/api/env/drift`,
      pricing: "$0.003 USDC (Base)",
      description:
        "3-way schema drift comparator across .env, .env.example & code process.env references ($0.003 Base USDC)",
      accepts: buildAccept(
        PRICING.driftAtomic,
        "3-Way .env vs .env.example & Code Drift Comparator ($0.003 Base USDC)",
        `${baseUrl}/api/env/drift`
      ),
    },
    {
      method: "POST",
      url: `${baseUrl}/api/env/harden`,
      pricing: "$0.003 USDC (Base)",
      description:
        "Sanitize .env.example templates, compile hardened .gitignore rules & emit a zero-dep validateRuntimeEnv boot guard ($0.003 Base USDC)",
      accepts: buildAccept(
        PRICING.hardenAtomic,
        "Deterministic .env Sanitizer & Boot Guard Compiler ($0.003 Base USDC)",
        `${baseUrl}/api/env/harden`
      ),
    },
    {
      method: "GET",
      url: `${baseUrl}/api/env/fixtures`,
      pricing: "$0.002 USDC (Base)",
      description:
        "Generate 4 calibrated NEXT_PUBLIC_ secret leak, Dockerfile ARG & env-schema drift chaos fixtures ($0.002 Base USDC)",
      accepts: buildAccept(
        PRICING.fixturesAtomic,
        "Calibrated Env Leak & Schema Drift Fixtures ($0.002 Base USDC)",
        `${baseUrl}/api/env/fixtures`
      ),
    },
  ];

  return {
    version: "x402/2",
    x402Version: 2,
    service: `${SERVICE_NAME} — Deterministic .env, Client-Bundle Secret Leak & Schema Drift Firewall`,
    payTo: PAY_TO_ADDRESS,
    network: "eip155:8453",
    sampleUrl: `${baseUrl}/api/sample/audit`,
    resources: endpoints.map((e) => e.url),
    accepts: endpoints[0].accepts,
    endpoints,
    discovery: {
      mcp: `${baseUrl}/mcp`,
      mcpManifest: `${baseUrl}/.well-known/mcp.json`,
      openapi: `${baseUrl}/openapi.json`,
      llms: `${baseUrl}/llms.txt`,
    },
    hub: HUB_URL,
  };
}

export function buildMcpManifest(baseUrl = CANONICAL_URL) {
  return {
    name: SERVICE_ID,
    displayName: SERVICE_NAME,
    version: SERVICE_VERSION,
    description:
      "Deterministic sub-5ms .env, NEXT_PUBLIC_/VITE_ client-bundle secret leak, Dockerfile ARG & env-schema drift firewall via x402 ($0.002), Streamable HTTP MCP & CLI.",
    url: baseUrl,
    remotes: [{ type: "streamable-http", url: `${baseUrl}/mcp` }],
    x402: {
      network: "eip155:8453",
      asset: BASE_USDC_ADDRESS,
      payTo: PAY_TO_ADDRESS,
      endpoints: [
        { path: "/api/env/audit", method: "POST", priceUsd: "0.002", amountAtomic: PRICING.auditAtomic },
        { path: "/api/env/drift", method: "POST", priceUsd: "0.003", amountAtomic: PRICING.driftAtomic },
        { path: "/api/env/harden", method: "POST", priceUsd: "0.003", amountAtomic: PRICING.hardenAtomic },
        { path: "/api/env/fixtures", method: "GET", priceUsd: "0.002", amountAtomic: PRICING.fixturesAtomic },
      ],
    },
    repository: GITHUB_REPO_URL,
  };
}

export function buildOpenApiSpec(baseUrl = CANONICAL_URL) {
  const sampleAudit = getSampleEnvAudit("client_bundle_leak");
  const sampleDrift = getSampleEnvDrift("env_schema_drift");
  const sampleHarden = getSampleEnvHarden("client_bundle_leak");
  const sampleFixtures = generateEnvFixtures({ scenario: "all" });

  return {
    openapi: "3.1.0",
    info: {
      title: SERVICE_NAME,
      version: SERVICE_VERSION,
      description:
        "Deterministic .env, NEXT_PUBLIC_/VITE_ Client-Bundle Secret Leak, Dockerfile ARG & Env-Schema Drift Firewall via x402 ($0.002) & MCP.",
      contact: { name: "Psyverse", url: PAYMENT_PORTAL },
      "x-guidance": `1. Test FREE /api/health, /api/sample/audit, /api/sample/drift, /api/sample/harden, /api/sample/fixtures, or /mcp first. 2. Paid x402 routes require EIP-3009 Base USDC to ${PAY_TO_ADDRESS} via PAYMENT-SIGNATURE ($0.002-$0.003). 3. Self-host the $19 EnvGuard Kit via POST /api/verify-tx.`,
    },
    servers: [{ url: baseUrl }],
    paths: {
      "/api/health": {
        get: {
          operationId: "getHealth",
          summary: "Service health and endpoint pricing",
          security: [],
          responses: { "200": { description: "Healthy service status JSON" } },
        },
      },
      "/api/sample/audit": {
        get: {
          operationId: "getSampleEnvAudit",
          summary: "Free calibrated NEXT_PUBLIC_ secret leak & missing .gitignore audit sample",
          security: [],
          responses: { "200": { description: "Deterministic env audit JSON" } },
        },
      },
      "/api/sample/drift": {
        get: {
          operationId: "getSampleEnvDrift",
          summary: "Free calibrated .env vs .env.example & code drift sample",
          security: [],
          responses: { "200": { description: "Deterministic env drift JSON" } },
        },
      },
      "/api/sample/harden": {
        get: {
          operationId: "getSampleEnvHarden",
          summary: "Free calibrated .env.example sanitizer & boot validator compiler sample",
          security: [],
          responses: { "200": { description: "Sanitized .env.example and validateEnv snippet" } },
        },
      },
      "/api/sample/fixtures": {
        get: {
          operationId: "getSampleEnvFixtures",
          summary: "Free calibrated env secret leak chaos fixtures",
          security: [],
          responses: { "200": { description: "Env leak chaos fixtures JSON" } },
        },
      },
      "/api/env/audit": {
        post: {
          operationId: "auditEnvBundle",
          summary: "Audit .env, .env.example, client code, Dockerfile & .gitignore for leaks ($0.002 Base USDC)",
          "x-payment-info": {
            protocols: ["x402"],
            pricingMode: "fixed",
            price: "0.002",
            currency: "USDC",
            network: "eip155:8453",
          },
          requestBody: {
            required: true,
            content: {
              "application/json": {
                schema: {
                  type: "object",
                  properties: {
                    envText: { type: "string" },
                    exampleEnvText: { type: "string" },
                    sourceText: { type: "string" },
                    dockerfileText: { type: "string" },
                    gitignoreText: { type: "string" },
                  },
                },
                example: {
                  envText: "NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY=secret123",
                  exampleEnvText: "OPENAI_API_KEY=sk-live-1234567890abcdef1234",
                },
              },
            },
          },
          responses: {
            "200": {
              description: "Deterministic env security audit JSON",
              content: { "application/json": { example: sampleAudit } },
            },
            "402": { description: "Payment Required (x402 EIP-3009 Base USDC)" },
          },
        },
      },
      "/api/env/drift": {
        post: {
          operationId: "compareEnvDrift",
          summary: "Compare .env vs .env.example & code process.env references ($0.003 Base USDC)",
          "x-payment-info": {
            protocols: ["x402"],
            pricingMode: "fixed",
            price: "0.003",
            currency: "USDC",
            network: "eip155:8453",
          },
          requestBody: {
            required: true,
            content: {
              "application/json": {
                schema: {
                  type: "object",
                  properties: {
                    envText: { type: "string" },
                    exampleEnvText: { type: "string" },
                    sourceText: { type: "string" },
                  },
                },
                example: {
                  envText: "DATABASE_URL=postgres://localhost/app",
                  exampleEnvText: "OPENAI_API_KEY=<OPENAI_API_KEY>",
                  sourceText: "const k = process.env.BILLING_WEBHOOK_SECRET;",
                },
              },
            },
          },
          responses: {
            "200": {
              description: "3-way env schema drift JSON",
              content: { "application/json": { example: sampleDrift } },
            },
            "402": { description: "Payment Required (x402 EIP-3009 Base USDC)" },
          },
        },
      },
      "/api/env/harden": {
        post: {
          operationId: "hardenEnvConfig",
          summary: "Sanitize .env.example, harden .gitignore & emit zero-dep validateEnv.mjs ($0.003 Base USDC)",
          "x-payment-info": {
            protocols: ["x402"],
            pricingMode: "fixed",
            price: "0.003",
            currency: "USDC",
            network: "eip155:8453",
          },
          requestBody: {
            required: true,
            content: {
              "application/json": {
                schema: {
                  type: "object",
                  properties: {
                    envText: { type: "string" },
                    exampleEnvText: { type: "string" },
                    sourceText: { type: "string" },
                    gitignoreText: { type: "string" },
                  },
                },
                example: {
                  envText: "NEXT_PUBLIC_ADMIN_SECRET=changeme",
                  exampleEnvText: "OPENAI_API_KEY=sk-live-1234567890abcdef1234",
                },
              },
            },
          },
          responses: {
            "200": {
              description: "Hardened env templates and startup guard JSON",
              content: { "application/json": { example: sampleHarden } },
            },
            "402": { description: "Payment Required (x402 EIP-3009 Base USDC)" },
          },
        },
      },
      "/api/env/fixtures": {
        get: {
          operationId: "getEnvFixtures",
          summary: "Generate calibrated env leak & schema drift regression fixtures ($0.002 Base USDC)",
          parameters: [
            {
              name: "scenario",
              in: "query",
              required: false,
              schema: { type: "string", default: "all" },
              description: "Fixture scenario key or 'all'",
            },
          ],
          "x-payment-info": {
            protocols: ["x402"],
            pricingMode: "fixed",
            price: "0.002",
            currency: "USDC",
            network: "eip155:8453",
          },
          responses: {
            "200": {
              description: "Env leak chaos fixtures JSON",
              content: { "application/json": { example: sampleFixtures } },
            },
            "402": { description: "Payment Required (x402 EIP-3009 Base USDC)" },
          },
        },
      },
    },
  };
}

export function buildLlmsTxt(baseUrl = CANONICAL_URL) {
  return `# ${SERVICE_NAME}
> Deterministic sub-5ms .env, NEXT_PUBLIC_/VITE_ Client-Bundle Secret Leak, Dockerfile ARG & Env-Schema Drift Firewall (Base USDC x402 + Streamable HTTP MCP + Zero-Network CLI).

- Live Web: ${baseUrl}/
- Remote MCP: ${baseUrl}/mcp
- x402 Discovery: ${baseUrl}/.well-known/x402.json
- OpenAPI 3.1: ${baseUrl}/openapi.json
- GitHub: ${GITHUB_REPO_URL}
- CLI: npx -y github:gewenbo01-debug/envguard-x402 --audit --sample

## Free Endpoints
- GET ${baseUrl}/api/health
- GET ${baseUrl}/api/sample/audit
- GET ${baseUrl}/api/sample/drift
- GET ${baseUrl}/api/sample/harden
- GET ${baseUrl}/api/sample/fixtures
- GET ${baseUrl}/api/sample-kit

## Paid x402 Endpoints (Base USDC eip155:8453 -> ${PAY_TO_ADDRESS})
- POST ${baseUrl}/api/env/audit ($0.002)
- POST ${baseUrl}/api/env/drift ($0.003)
- POST ${baseUrl}/api/env/harden ($0.003)
- GET ${baseUrl}/api/env/fixtures ($0.002)

## Guides
${ENVGUARD_GUIDES.map((g) => `- ${baseUrl}/guides/${g.slug}: ${g.title}`).join("\n")}
`;
}
