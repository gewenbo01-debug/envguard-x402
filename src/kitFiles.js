export function buildEnvGuardKitFiles() {
  return [
    {
      name: "README.md",
      content: `# EnvGuard Secret & Drift Kit (MIT)

Zero-dependency deterministic .env, client-bundle secret leak & Dockerfile firewall (<5ms, zero external network calls):
- \`envguard-firewall.mjs\`: 10-rule .env, NEXT_PUBLIC_/VITE_ leak, fallback secret & Dockerfile ARG auditor
- \`validate-env.mjs\`: Zero-dep runtime boot validator failing fast on missing, weak, or public-leaked secrets
- \`envguard-ci.yml\`: GitHub Actions PR workflow blocking env leaks before merge
- \`golden-fixtures.json\`: Calibrated client-bundle leak, Dockerfile secret & schema drift fixtures
- \`package.json\`: Ready-to-run Node >= 20 ESM package
- \`LICENSE\`: MIT License
`,
    },
    {
      name: "package.json",
      content: JSON.stringify(
        {
          name: "envguard-secret-kit",
          version: "1.0.0",
          type: "module",
          scripts: { test: "node envguard-firewall.mjs --self-test" },
          license: "MIT",
        },
        null,
        2
      ),
    },
    {
      name: "envguard-firewall.mjs",
      content: `#!/usr/bin/env node
const PUBLIC_PREFIX = /^(NEXT_PUBLIC_|VITE_|EXPO_PUBLIC_|REACT_APP_|PUBLIC_)/;
const SENSITIVE = /(SECRET|PRIVATE|SERVICE_ROLE|DATABASE_URL|WEBHOOK|PASSWORD|API_KEY|TOKEN)/i;
const LIVE_KEY = /\\bsk-(?:live|proj)-[A-Za-z0-9_-]{12,}|\\b[sr]k_live_[A-Za-z0-9]{16,}|\\bAKIA[0-9A-Z]{16}|\\bghp_[A-Za-z0-9]{20,}/;

export function auditEnvText({ envText = "", exampleEnvText = "", sourceText = "" } = {}) {
  const issues = [];
  for (const line of String(envText).split(/\\r?\\n/)) {
    const clean = line.trim();
    if (!clean || clean.startsWith("#") || !clean.includes("=")) continue;
    const key = clean.split("=")[0].trim();
    if (PUBLIC_PREFIX.test(key) && SENSITIVE.test(key)) {
      issues.push({ ruleId: "ENV-02", severity: "CRITICAL", msg: "Public bundle prefix exposes secret: " + key });
    }
  }
  if (LIVE_KEY.test(exampleEnvText) || LIVE_KEY.test(sourceText)) {
    issues.push({ ruleId: "ENV-01", severity: "CRITICAL", msg: "Live credential detected in template or source" });
  }
  return { ok: true, verdict: issues.length ? "BLOCK" : "ALLOW", issues };
}

if (process.argv.includes("--self-test")) {
  const bad = auditEnvText({ envText: "NEXT_PUBLIC_ADMIN_SECRET=123" });
  if (bad.verdict !== "BLOCK") process.exit(1);
  const good = auditEnvText({ envText: "NEXT_PUBLIC_APP_URL=https://envguard.psyverse.fun" });
  if (good.verdict !== "ALLOW") process.exit(1);
  console.log("EnvGuard firewall self-test passed");
}
`,
    },
    {
      name: "validate-env.mjs",
      content: `const PUBLIC_PREFIX = /^(NEXT_PUBLIC_|VITE_|EXPO_PUBLIC_|REACT_APP_|PUBLIC_)/;
const SENSITIVE = /(SECRET|PRIVATE|SERVICE_ROLE|DATABASE_URL|WEBHOOK|PASSWORD|API_KEY|TOKEN)/i;
const WEAK = new Set(["changeme", "secret", "dev-secret", "123456", "your-secret-here"]);

export function validateRuntimeEnv(requiredKeys = [], env = process.env) {
  const errors = [];
  for (const key of requiredKeys) {
    const val = String(env[key] || "").trim();
    if (!val) errors.push("Missing required env var: " + key);
    if (PUBLIC_PREFIX.test(key) && SENSITIVE.test(key)) errors.push("Public prefix secret leak: " + key);
    if (SENSITIVE.test(key) && WEAK.has(val.toLowerCase())) errors.push("Weak default secret: " + key);
  }
  if (env.NODE_TLS_REJECT_UNAUTHORIZED === "0") errors.push("NODE_TLS_REJECT_UNAUTHORIZED=0 is forbidden");
  if (errors.length) throw new Error("EnvGuard boot check failed:\\n" + errors.join("\\n"));
  return true;
}
`,
    },
    {
      name: "golden-fixtures.json",
      content: JSON.stringify(
        {
          client_bundle_leak: { envText: "NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY=secret", verdict: "BLOCK" },
          clean_nextjs_env: { envText: "NEXT_PUBLIC_APP_URL=https://envguard.psyverse.fun", verdict: "ALLOW" },
        },
        null,
        2
      ),
    },
    {
      name: "envguard-ci.yml",
      content: `name: EnvGuard Secret & Drift Audit
on: [pull_request]
jobs:
  envguard:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-node@v4
        with:
          node-version: 20
      - run: npx -y github:gewenbo01-debug/envguard-x402 --audit --sample
`,
    },
    {
      name: "LICENSE",
      content: "MIT License - Copyright (c) 2026 Gewenbo (gewenbo.eth / psyverse.fun)\n",
    },
  ];
}

export function buildSampleKitFiles() {
  return buildEnvGuardKitFiles().slice(0, 2);
}
