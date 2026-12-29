export const PORT = Number(process.env.PORT || 3000);
export const SERVICE_ID = "io.github.gewenbo01-debug/envguard-x402";
export const SERVICE_NAME = "EnvGuard x402";
export const SERVICE_VERSION = "1.0.0";
export const CANONICAL_URL = "https://envguard.psyverse.fun";
export const HUB_URL = "https://sovereign-ai.psyverse.fun";
export const PAYMENT_PORTAL = "https://psyverse.fun/payment";
export const PAYPAL_URL = "https://paypal.me/gewenbo888/19";
export const GITHUB_REPO_URL = "https://github.com/gewenbo01-debug/envguard-x402";
export const GLAMA_CONNECTOR_URL = "https://glama.ai/mcp/connectors/io.github.gewenbo01-debug/envguard-x402";
export const GLAMA_BADGE_URL = "https://glama.ai/mcp/connectors/io.github.gewenbo01-debug/envguard-x402/badges/score.svg";

export const PAY_TO_ADDRESS = "0x240C74A953Fc04Fe8cD713c68b53e94d9b449F8C";
export const BASE_USDC_ADDRESS = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
export const FACILITATOR_URL = process.env.X402_FACILITATOR_URL || "https://facilitator.payai.network";

export const LICENSE_SIGNING_SECRET =
  process.env.LICENSE_SIGNING_SECRET || "envguard-x402-v1-hmac-signing-key-gewenbo";

export const PRICING = {
  auditUsd: 0.002,
  auditAtomic: "2000",
  driftUsd: 0.003,
  driftAtomic: "3000",
  hardenUsd: 0.003,
  hardenAtomic: "3000",
  fixturesUsd: 0.002,
  fixturesAtomic: "2000",
  kitUsd: 19,
};

export const EVM_PAYMENT_CHAINS = {
  base: {
    id: "base",
    chainId: 8453,
    name: "Base Mainnet",
    rpc: process.env.BASE_RPC_URL || "https://base-rpc.publicnode.com",
    tokens: { USDC: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913" },
    decimals: 6,
    explorer: "https://basescan.org/tx/",
  },
  arbitrum: {
    id: "arbitrum",
    chainId: 42161,
    name: "Arbitrum One",
    rpc: process.env.ARBITRUM_RPC_URL || "https://arbitrum-one-rpc.publicnode.com",
    tokens: {
      USDC: "0xaf88d065e77c8cC2239327C5EDb3A432268e5831",
      USDT: "0xFd086bC7CD5C481DCC9C85ebE478A1C0b69FCbb9",
    },
    decimals: 6,
    explorer: "https://arbiscan.io/tx/",
  },
  polygon: {
    id: "polygon",
    chainId: 137,
    name: "Polygon PoS",
    rpc: process.env.POLYGON_RPC_URL || "https://polygon-bor-rpc.publicnode.com",
    tokens: {
      USDC: "0x3c499c542cEF5E3811e1192ce70d8cC03d5c3359",
      USDT: "0xc2132D05D31c914a87C6611C10748AEb04B58e8F",
    },
    decimals: 6,
    explorer: "https://polygonscan.com/tx/",
  },
  ethereum: {
    id: "ethereum",
    chainId: 1,
    name: "Ethereum Mainnet",
    rpc: process.env.ETH_RPC_URL || "https://ethereum-rpc.publicnode.com",
    tokens: {
      USDC: "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48",
      USDT: "0xdAC17F958D2ee523a2206206994597C13D831ec7",
    },
    decimals: 6,
    explorer: "https://etherscan.io/tx/",
  },
  optimism: {
    id: "optimism",
    chainId: 10,
    name: "Optimism",
    rpc: process.env.OPTIMISM_RPC_URL || "https://mainnet.optimism.io",
    tokens: {
      USDC: "0x0b2C639c533813f4Aa9D7837CAf62653d097Ff85",
      USDT: "0x94b008aA00579c1307B0EF2c499aD98a8ce58e58",
    },
    decimals: 6,
    explorer: "https://optimistic.etherscan.io/tx/",
  },
};

export const SAMPLE_SCENARIOS = [
  { mode: "audit", scenario: "client_bundle_leak", label: "NEXT_PUBLIC_ Secret + Fallback Key + Missing .gitignore (BLOCK)" },
  { mode: "audit", scenario: "dockerfile_arg_secret", label: "Dockerfile ARG/ENV Secret + Client Component Leak (BLOCK)" },
  { mode: "drift", scenario: "env_schema_drift", label: ".env vs .env.example Drift + Undocumented Code Env Keys (BLOCK)" },
  { mode: "audit", scenario: "clean_nextjs_env", label: "Clean Server-Only Env Config & .gitignore (ALLOW)" },
  { mode: "harden", scenario: "client_bundle_leak", label: "Sanitize .env.example & Emit Startup Env Validator" },
  { mode: "fixtures", scenario: "all", label: "Generate All 4 Calibrated Env Leak Fixtures" },
];

export const ENVGUARD_GUIDES = [
  {
    slug: "stop-next-public-and-vite-client-bundle-secret-leaks",
    title: "Stop NEXT_PUBLIC_ and VITE_ Client-Bundle Secret Leaks Before Deploy",
    description:
      "Deterministic sub-5ms scanner catching NEXT_PUBLIC_, VITE_, EXPO_PUBLIC_, and REACT_APP_ secret variables, hardcoded fallbacks, and 'use client' process.env leaks.",
    summary:
      "Next.js, Vite, and Expo inline any variable starting with NEXT_PUBLIC_ or VITE_ directly into public browser JavaScript bundles, turning one misnamed Supabase service role or Stripe secret key into an immediate full-account breach.",
    competitor: "Generic Regex Secret Scanners",
    competitorRule:
      "Choose enterprise DLP platforms like GitGuardian if you need organization-wide git history alerting across 500 repos; choose EnvGuard when you need deterministic <5ms NEXT_PUBLIC_/VITE_ prefix checks, .env drift validation, and self-hosted CI gating.",
    pitfalls: [
      "Naming private credentials NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY or VITE_OPENAI_API_KEY so bundlers ship them to every visitor.",
      "Writing fallback secrets like process.env.JWT_SECRET || 'dev-secret-123' or real sk_live_ literals inside TypeScript modules.",
      "Accessing server-only env vars inside 'use client' components without a server-only boundary check.",
    ],
    rows: [
      ["Verification Latency", "< 5ms deterministic in-memory audit", "Cloud webhook queue or multi-second container"],
      ["Framework Awareness", "Flags NEXT_PUBLIC_/VITE_/EXPO_PUBLIC_ + 'use client' reads", "Pattern-only regex ignores variable prefix exposure"],
      ["Pricing", "$0.002 Base USDC or $19 MIT kit (101-kit bundle)", "$39-$299/seat/mo SaaS subscription"],
    ],
    faqs: [
      {
        q: "How does EnvGuard catch NEXT_PUBLIC_ and VITE_ leaks even before secrets look like sk_live_?",
        a: "Rule ENV-02 inspects every client-exposed prefix (NEXT_PUBLIC_, VITE_, EXPO_PUBLIC_, REACT_APP_, PUBLIC_) for sensitive suffixes such as SECRET, SERVICE_ROLE, PRIVATE, DATABASE_URL, WEBHOOK, or API_KEY regardless of value format.",
      },
      {
        q: "Does EnvGuard send my .env secrets to any external server or LLM?",
        a: "No. All 10 rules (ENV-01 through ENV-10) execute deterministically in stateless Node.js memory with zero payload persistence and can also run completely offline via npx CLI.",
      },
    ],
  },
  {
    slug: "catch-env-example-schema-drift-and-undocumented-keys",
    title: "Catch .env vs .env.example Schema Drift and Undocumented Code Env Keys",
    description:
      "Diff .env, .env.example, and source code process.env references in <5ms to prevent missing production variables and unmasked secrets in templates.",
    summary:
      "When developers or AI coding agents add a new process.env.BILLING_WEBHOOK_SECRET in code without updating .env.example, staging deploys fail silently at runtime or templates accidentally ship real credentials.",
    competitor: "Manual .env Checklist Reviews",
    competitorRule:
      "Choose hosted secret managers like Doppler or Infisical if you want centralized cloud secret syncing; choose EnvGuard to deterministically diff .env, .env.example, and code references inside PR CI before merge.",
    pitfalls: [
      "Code reading process.env.RESEND_API_KEY or import.meta.env.VITE_API_URL that never appears in .env.example.",
      "Developers pasting live tokens or database passwords into .env.example for convenience and committing it.",
      "Production deployments missing required keys present in local .env because no startup schema guard runs on boot.",
    ],
    rows: [
      ["3-Way Drift Diff", "Compares .env, .env.example & code process.env reads", "Only noticed after deploy crashes at runtime"],
      ["Template Sanitizer", "POST /api/env/harden strips real keys from .env.example", "Manual find-and-replace across files"],
      ["CI Integration", "npx envguard-x402 --scan-dir . exits 1 on BLOCK", "Relies on PR reviewers spotting missing keys"],
    ],
    faqs: [
      {
        q: "How does POST /api/env/drift compare code against .env.example?",
        a: "It extracts keys from .env, .env.example, and every process.env / import.meta.env / os.getenv reference in your source snippet, reporting missing template keys, missing runtime keys, and unmasked template values.",
      },
      {
        q: "Can EnvGuard generate a startup validator automatically?",
        a: "Yes. POST /api/env/harden compiles a zero-dependency Node.js validateEnv.mjs guard plus a sanitized .env.example and hardened .gitignore.",
      },
    ],
  },
  {
    slug: "prevent-dockerfile-arg-env-and-gitignore-secret-leaks",
    title: "Prevent Dockerfile ARG/ENV Secret Baking and Missing .gitignore Rules",
    description:
      "Detect Dockerfile ARG/ENV secrets, COPY .env layers, and missing .gitignore patterns before secrets become permanent OCI image layers.",
    summary:
      "Passing API keys through Dockerfile ARG or ENV directives or copying .env into a container image embeds those credentials into image history and build caches permanently even if deleted in a later layer.",
    competitor: "Full Container Image Scanners",
    competitorRule:
      "Choose heavy image scanners like Trivy if you need OS CVE scanning on built tarballs; choose EnvGuard to block Dockerfile ARG/ENV secrets, COPY .env, and .gitignore gaps before docker build ever runs.",
    pitfalls: [
      "Using ARG OPENAI_API_KEY or ENV DATABASE_URL in Dockerfiles so secrets persist in docker history.",
      "Running COPY . . without .env in .dockerignore or .gitignore, baking local secrets into containers.",
      "Committing .env.local or .env.production because .gitignore only listed .env.",
    ],
    rows: [
      ["Dockerfile Layer Check", "Catches ARG/ENV secret keys & COPY .env immediately", "Scans only after full image build completes"],
      [".gitignore Coverage", "Verifies .env, .env.local, .env.*.local & .env.production", "Often overlooked in boilerplate repos"],
      ["Execution Speed", "< 5ms stateless JSON or CLI scan", "30s-3m container pull & filesystem unpack"],
    ],
    faqs: [
      {
        q: "Why are Dockerfile ARG values dangerous for secrets?",
        a: "Docker records build-time ARG values in image metadata and intermediate build layers, making them readable via docker history by anyone who pulls the image.",
      },
      {
        q: "Which .env patterns does ENV-04 enforce in .gitignore?",
        a: "ENV-04 checks that .gitignore ignores .env, .env.local, .env.*.local (or .env*), and .env.production without ignoring .env.example.",
      },
    ],
  },
  {
    slug: "audit-ai-generated-code-for-hardcoded-env-fallbacks",
    title: "Audit AI-Generated Code for Hardcoded Env Fallbacks and Weak Defaults",
    description:
      "Catch process.env.SECRET || 'fallback' anti-patterns, weak 'changeme' placeholders, and NODE_TLS_REJECT_UNAUTHORIZED=0 flags in <5ms.",
    summary:
      "AI coding assistants frequently keep prototypes working by adding fallback strings after process.env reads or disabling TLS verification in .env, silently bypassing authentication and certificate checks in production.",
    competitor: "Full SAST Linters (Semgrep / SonarQube)",
    competitorRule:
      "Choose Semgrep if you have a dedicated AppSec team managing custom AST rulesets; choose EnvGuard for an instant zero-config firewall focused on env secrets, fallbacks, and runtime flags.",
    pitfalls: [
      "Fallback expressions like process.env.JWT_SECRET || 'dev-secret' allowing attackers to forge admin JWTs when env is unset.",
      "Hardcoded sk-live- or ghp_ fallback literals left in helper utilities after a quick debugging session.",
      "Setting NODE_TLS_REJECT_UNAUTHORIZED=0 or SKIP_ENV_VALIDATION=1 inside .env files and copying them to staging.",
    ],
    rows: [
      ["Fallback Detection", "Flags || and ?? default literals on secret env keys", "Basic linters allow string fallbacks"],
      ["Dangerous Flags", "Blocks NODE_TLS_REJECT_UNAUTHORIZED=0 & SKIP_ENV_VALIDATION", "Ignored by standard dotenv parsers"],
      ["Zero-Network CLI", "npx envguard-x402 --scan-dir . works air-gapped", "Requires cloud dashboard or heavy Java/Python runtimes"],
    ],
    faqs: [
      {
        q: "What fallback patterns trigger rule ENV-03?",
        a: "ENV-03 catches process.env.<KEY> || '...', import.meta.env.<KEY> ?? '...', Deno.env.get('<KEY>') || '...', and os.getenv('<KEY>', '...') whenever the key is sensitive or the literal matches a secret or weak fallback.",
      },
      {
        q: "How much does the EnvGuard x402 API cost?",
        a: "Free previews and local CLI scans cost $0. Pay-per-call x402 endpoints cost $0.002-$0.003 Base USDC, or self-host the 6-file MIT kit for $19.",
      },
    ],
  },
  {
    slug: "harden-nextjs-vite-env-configs-for-production",
    title: "Harden Next.js, Vite and Node.js Env Configs with Zero-Dep Startup Guards",
    description:
      "Automatically redact leaked .env.example templates, compile hardened .gitignore rules, and generate a zero-dependency validateEnv.mjs boot check.",
    summary:
      "Most production outages happen because apps boot happily with missing or weak environment variables and crash only when a billing webhook or auth flow executes hours later.",
    competitor: "Cloud Env Platforms & Heavy Runtime Schemas",
    competitorRule:
      "Choose Zod if you already bundle runtime schemas across your monorepo; choose EnvGuard's harden output when you want a zero-dependency 40-line boot validator and sanitized .env.example in one deterministic call.",
    pitfalls: [
      "Booting web servers with undefined WEBHOOK_SECRET or weak 'changeme' values.",
      "Exposing server credentials via process.env inside shared utility modules imported by browser bundles.",
      "Leaving live keys inside .env.example so new contributors or forks inherit active credentials.",
    ],
    rows: [
      ["Sanitized .env.example", "Replaces real values with safe typed placeholders", "Manual editing error-prone"],
      ["Boot Guard Code", "Emits zero-dep validateEnv.mjs blocking weak/missing keys", "Silent undefined failures at runtime"],
      ["Bundle Upgrade", "Included in $59 All-101-Kit Sovereign AI Bundle", "$19 standalone MIT kit or per-seat SaaS"],
    ],
    faqs: [
      {
        q: "What does POST /api/env/harden output?",
        a: "It returns a sanitized .env.example, a hardened .gitignore block, a zero-dependency validateEnv.mjs startup validator, and a pre-vs-post EnvGuard score comparison.",
      },
      {
        q: "How do Claude Code, Cursor, or OpenClaw use EnvGuard via MCP?",
        a: "Connect to https://envguard.psyverse.fun/mcp over Streamable HTTP or run npx -y github:gewenbo01-debug/envguard-x402 --stdio locally.",
      },
    ],
  },
];
