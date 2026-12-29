import fs from "node:fs";
import path from "node:path";

const MAX_BYTES = 524288;

const SECRET_VALUE_PATTERNS = [
  { name: "OpenAI/Stripe Live Key", regex: /\bsk-(?:live|proj|svcacct|ant-api\d*)-[A-Za-z0-9_-]{12,}\b/ },
  { name: "Stripe Secret Key", regex: /\b[sr]k_live_[A-Za-z0-9]{16,}\b/ },
  { name: "Stripe Webhook Secret", regex: /\bwhsec_[A-Za-z0-9]{16,}\b/ },
  { name: "AWS Access Key ID", regex: /\bAKIA[0-9A-Z]{16}\b/ },
  { name: "GitHub Token", regex: /\b(?:ghp|gho|ghu|ghs)_[A-Za-z0-9]{20,}\b|\bgithub_pat_[A-Za-z0-9_]{20,}\b/ },
  { name: "Slack Token", regex: /\bxox[bpas]-[A-Za-z0-9-]{12,}\b/ },
  { name: "Google API Key", regex: /\bAIza[0-9A-Za-z_-]{20,}\b/ },
  { name: "Private Key PEM", regex: /-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----/ },
  { name: "Credential DB URI", regex: /\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp):\/\/[^:\s"']+:[^@\s"']+@[^/\s"']+/i },
];

const PUBLIC_PREFIX_RE = /^(NEXT_PUBLIC_|VITE_|EXPO_PUBLIC_|REACT_APP_|PUBLIC_|NUXT_PUBLIC_)/;
const SENSITIVE_KEY_RE =
  /(SECRET|PRIVATE|SERVICE_ROLE|DATABASE_URL|POSTGRES|REDIS_URL|MONGO|WEBHOOK|SIGNING|ADMIN_KEY|MASTER_KEY|PASSWORD|PASSWD|JWT_KEY|TOKEN|API_KEY|OPENAI|ANTHROPIC|STRIPE_SK|AWS_SECRET)/i;
const SAFE_PUBLIC_KEY_RE = /(PUBLISHABLE_KEY|PUBLIC_KEY|ANON_KEY|CLIENT_ID|APP_URL|SITE_URL|GA_ID|POSTHOG_KEY)/i;

const WEAK_SECRET_VALUES = new Set([
  "changeme",
  "change-me",
  "secret",
  "my-secret",
  "dev-secret",
  "test-secret",
  "secret123",
  "password",
  "123456",
  "12345678",
  "admin",
  "your-secret-here",
  "replace-me",
  "todo",
]);

const SEVERITY_PENALTY = {
  CRITICAL: 30,
  HIGH: 18,
  MEDIUM: 10,
  LOW: 5,
};

function stripQuotes(val) {
  const s = String(val || "").trim();
  if ((s.startsWith('"') && s.endsWith('"')) || (s.startsWith("'") && s.endsWith("'"))) {
    return s.slice(1, -1);
  }
  return s;
}

export function parseEnvPairs(text) {
  const entries = [];
  const lines = String(text || "").split(/\r?\n/);
  for (let i = 0; i < lines.length; i += 1) {
    const raw = lines[i].trim();
    if (!raw || raw.startsWith("#")) continue;
    const cleaned = raw.startsWith("export ") ? raw.slice(7).trim() : raw;
    const eq = cleaned.indexOf("=");
    if (eq <= 0) continue;
    const key = cleaned.slice(0, eq).trim();
    if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(key)) continue;
    const val = stripQuotes(cleaned.slice(eq + 1));
    entries.push({ key, value: val, line: i + 1 });
  }
  return entries;
}

function isPlaceholderValue(val) {
  const v = String(val || "").trim();
  if (!v) return true;
  if (/^(?:<[^>]+>|\$\{[^}]+\}|xxx+|your[-_].*|example[-_].*|placeholder|replace[-_].*)$/i.test(v)) {
    return true;
  }
  return false;
}

function extractCodeEnvReads(sourceText) {
  const keys = new Set();
  const src = String(sourceText || "");
  for (const m of src.matchAll(/\bprocess\.env\.([A-Z0-9_]{2,})\b/g)) keys.add(m[1]);
  for (const m of src.matchAll(/\bimport\.meta\.env\.([A-Z0-9_]{2,})\b/g)) keys.add(m[1]);
  for (const m of src.matchAll(/\bDeno\.env\.get\(\s*["']([A-Z0-9_]{2,})["']\s*\)/g)) keys.add(m[1]);
  for (const m of src.matchAll(/\bos\.(?:getenv|environ\.get)\(\s*["']([A-Z0-9_]{2,})["']/g)) keys.add(m[1]);
  return [...keys];
}

function addFinding(findings, { ruleId, severity, title, evidence, fix }) {
  findings.push({ ruleId, severity, title, evidence, fix });
}

export function validateEnvInput(input = {}) {
  if (!input || typeof input !== "object") return "Request body must be a JSON object.";
  if (input.sample) return null;
  const totalSize =
    Buffer.byteLength(String(input.envText || ""), "utf8") +
    Buffer.byteLength(String(input.exampleEnvText || ""), "utf8") +
    Buffer.byteLength(String(input.sourceText || ""), "utf8") +
    Buffer.byteLength(String(input.dockerfileText || ""), "utf8") +
    Buffer.byteLength(String(input.gitignoreText || ""), "utf8");
  if (totalSize === 0) {
    return "Provide at least one of envText, exampleEnvText, sourceText, dockerfileText, or gitignoreText (or set sample: true).";
  }
  if (totalSize > MAX_BYTES) {
    return `Total payload exceeds ${MAX_BYTES} bytes limit.`;
  }
  return null;
}

export function auditEnvBundle({
  envText = "",
  exampleEnvText = "",
  sourceText = "",
  dockerfileText = "",
  gitignoreText = "",
  filename = ".env",
} = {}) {
  const start = performance.now();
  const findings = [];
  const envEntries = parseEnvPairs(envText);
  const exampleEntries = parseEnvPairs(exampleEnvText);
  const envMap = new Map(envEntries.map((e) => [e.key, e.value]));
  const exampleMap = new Map(exampleEntries.map((e) => [e.key, e.value]));

  // ENV-01: Live provider credentials inside example templates, source code, or Dockerfile
  const nonSecretSurfaces = [
    { label: ".env.example", text: exampleEnvText },
    { label: "sourceText", text: sourceText },
    { label: "dockerfileText", text: dockerfileText },
  ];
  for (const surface of nonSecretSurfaces) {
    if (!surface.text) continue;
    for (const pat of SECRET_VALUE_PATTERNS) {
      const m = surface.text.match(pat.regex);
      if (m) {
        addFinding(findings, {
          ruleId: "ENV-01",
          severity: "CRITICAL",
          title: `Live ${pat.name} exposed in ${surface.label}`,
          evidence: `${surface.label} contains ${m[0].slice(0, 14)}...`,
          fix: `Rotate the exposed credential immediately and replace with an empty placeholder in ${surface.label}.`,
        });
      }
    }
  }

  // ENV-02: Secret key exposed with browser-bundled public prefix
  const allEntries = [
    ...envEntries.map((e) => ({ ...e, src: filename })),
    ...exampleEntries.map((e) => ({ ...e, src: ".env.example" })),
  ];
  const seenPublicLeak = new Set();
  for (const entry of allEntries) {
    if (
      PUBLIC_PREFIX_RE.test(entry.key) &&
      SENSITIVE_KEY_RE.test(entry.key) &&
      !SAFE_PUBLIC_KEY_RE.test(entry.key) &&
      !seenPublicLeak.has(entry.key)
    ) {
      seenPublicLeak.add(entry.key);
      addFinding(findings, {
        ruleId: "ENV-02",
        severity: "CRITICAL",
        title: `Browser-bundled public prefix exposes sensitive variable ${entry.key}`,
        evidence: `${entry.src}:${entry.line} declares ${entry.key}`,
        fix: `Remove the public prefix (rename to server-only ${entry.key.replace(PUBLIC_PREFIX_RE, "")}) so bundlers never inline it into client JS.`,
      });
    }
  }

  // Also check code reading NEXT_PUBLIC_* / VITE_* sensitive keys
  if (sourceText) {
    for (const key of extractCodeEnvReads(sourceText)) {
      if (
        PUBLIC_PREFIX_RE.test(key) &&
        SENSITIVE_KEY_RE.test(key) &&
        !SAFE_PUBLIC_KEY_RE.test(key) &&
        !seenPublicLeak.has(key)
      ) {
        seenPublicLeak.add(key);
        addFinding(findings, {
          ruleId: "ENV-02",
          severity: "CRITICAL",
          title: `Client bundle references sensitive public env var ${key}`,
          evidence: `sourceText accesses ${key}`,
          fix: `Move this secret access behind a server route/API handler and rename without a public bundle prefix.`,
        });
      }
    }
  }

  // ENV-03: Hardcoded secret fallback in source code
  if (sourceText) {
    const fallbackRe =
      /(?:process\.env|import\.meta\.env)\.([A-Z0-9_]+)\s*(?:\|\||\?\?)\s*["']([^"']{4,})["']/g;
    for (const m of sourceText.matchAll(fallbackRe)) {
      const [, key, literal] = m;
      const looksSecret =
        SENSITIVE_KEY_RE.test(key) ||
        SECRET_VALUE_PATTERNS.some((p) => p.regex.test(literal)) ||
        WEAK_SECRET_VALUES.has(literal.toLowerCase());
      if (looksSecret) {
        addFinding(findings, {
          ruleId: "ENV-03",
          severity: "CRITICAL",
          title: `Hardcoded secret fallback for ${key}`,
          evidence: `${key} falls back to literal "${literal.slice(0, 16)}..."`,
          fix: `Fail fast at startup if process.env.${key} is unset instead of falling back to a hardcoded string.`,
        });
      }
    }
    const pyFallbackRe = /(?:os\.getenv|os\.environ\.get|Deno\.env\.get)\(\s*["']([A-Z0-9_]+)["']\s*,\s*["']([^"']{4,})["']\s*\)/g;
    for (const m of sourceText.matchAll(pyFallbackRe)) {
      const [, key, literal] = m;
      if (SENSITIVE_KEY_RE.test(key) || SECRET_VALUE_PATTERNS.some((p) => p.regex.test(literal))) {
        addFinding(findings, {
          ruleId: "ENV-03",
          severity: "CRITICAL",
          title: `Hardcoded env fallback for ${key}`,
          evidence: `${key} defaults to "${literal.slice(0, 16)}..."`,
          fix: `Require ${key} explicitly in environment validation rather than embedding a default secret.`,
        });
      }
    }
  }

  // ENV-04: .gitignore missing .env rules
  if (gitignoreText) {
    const lines = gitignoreText.split(/\r?\n/).map((l) => l.trim()).filter((l) => l && !l.startsWith("#"));
    const coversDotEnv = lines.some((l) => l === ".env" || l === ".env*" || l === ".env.*" || l === "*.env");
    const coversDotEnvLocal = lines.some(
      (l) => l === ".env.local" || l === ".env*.local" || l === ".env.*.local" || l === ".env*" || l === ".env.*"
    );
    if (!coversDotEnv || !coversDotEnvLocal) {
      addFinding(findings, {
        ruleId: "ENV-04",
        severity: "HIGH",
        title: ".gitignore fails to ignore .env or .env.*.local secret files",
        evidence: `Missing ${!coversDotEnv ? ".env" : ".env.*.local"} rule in .gitignore`,
        fix: "Add `.env`, `.env.*`, `!.env.example` to .gitignore immediately.",
      });
    }
  }

  // ENV-05: Dockerfile ARG/ENV baking secrets or COPY .env
  if (dockerfileText) {
    const dfLines = dockerfileText.split(/\r?\n/);
    for (let i = 0; i < dfLines.length; i += 1) {
      const line = dfLines[i].trim();
      const argEnvMatch = line.match(/^(?:ARG|ENV)\s+([A-Z0-9_]+)(?:=(.+))?/i);
      if (argEnvMatch && SENSITIVE_KEY_RE.test(argEnvMatch[1])) {
        addFinding(findings, {
          ruleId: "ENV-05",
          severity: "HIGH",
          title: `Dockerfile ${line.split(/\s+/)[0].toUpperCase()} bakes sensitive key ${argEnvMatch[1]} into image layers`,
          evidence: `Dockerfile:${i + 1}: ${line.slice(0, 64)}`,
          fix: `Use Docker BuildKit secret mounts (--mount=type=secret) or runtime env injection instead of ARG/ENV.`,
        });
      }
      if (/^(?:COPY|ADD)\s+.*\.env\b/i.test(line) && !/\.env\.example\b/i.test(line)) {
        addFinding(findings, {
          ruleId: "ENV-05",
          severity: "HIGH",
          title: "Dockerfile copies .env secret file into container image",
          evidence: `Dockerfile:${i + 1}: ${line}`,
          fix: "Exclude .env in .dockerignore and inject runtime environment variables at deploy time.",
        });
      }
    }
  }

  // ENV-06: Client component reading process.env non-public vars
  if (sourceText && /['"]use client['"]/.test(sourceText)) {
    const reads = extractCodeEnvReads(sourceText);
    const nonPublicReads = reads.filter((k) => !PUBLIC_PREFIX_RE.test(k) && k !== "NODE_ENV");
    if (nonPublicReads.length > 0) {
      addFinding(findings, {
        ruleId: "ENV-06",
        severity: "HIGH",
        title: `'use client' component accesses server env key(s): ${nonPublicReads.join(", ")}`,
        evidence: `Client file references process.env.${nonPublicReads[0]}`,
        fix: "Move secret/env access to a Server Component, API route, or Server Action guarded by `import 'server-only'`.",
      });
    }
  }

  // ENV-07: .env vs .env.example schema drift
  if (envText && exampleEnvText) {
    const missingInExample = [...envMap.keys()].filter((k) => !exampleMap.has(k));
    const missingInEnv = [...exampleMap.keys()].filter((k) => !envMap.has(k));
    if (missingInExample.length > 0) {
      addFinding(findings, {
        ruleId: "ENV-07",
        severity: "HIGH",
        title: `.env.example is missing ${missingInExample.length} key(s) present in .env`,
        evidence: `Missing from .env.example: ${missingInExample.slice(0, 5).join(", ")}`,
        fix: "Document every required key in .env.example with safe placeholder values.",
      });
    }
    if (missingInEnv.length > 0) {
      addFinding(findings, {
        ruleId: "ENV-07",
        severity: "MEDIUM",
        title: `.env is missing ${missingInEnv.length} key(s) required by .env.example`,
        evidence: `Missing from .env: ${missingInEnv.slice(0, 5).join(", ")}`,
        fix: "Populate the missing keys in your runtime environment before booting.",
      });
    }
  }

  // Also flag non-placeholder sensitive values inside .env.example
  for (const entry of exampleEntries) {
    if (SENSITIVE_KEY_RE.test(entry.key) && !isPlaceholderValue(entry.value)) {
      addFinding(findings, {
        ruleId: "ENV-07",
        severity: "HIGH",
        title: `.env.example contains non-placeholder value for sensitive key ${entry.key}`,
        evidence: `.env.example:${entry.line} sets ${entry.key}=${entry.value.slice(0, 10)}...`,
        fix: `Replace ${entry.key} in .env.example with an empty value or <${entry.key}> placeholder.`,
      });
    }
  }

  // ENV-08: Weak/default secret values in active .env
  for (const entry of envEntries) {
    if (
      SENSITIVE_KEY_RE.test(entry.key) &&
      entry.value &&
      WEAK_SECRET_VALUES.has(entry.value.toLowerCase())
    ) {
      addFinding(findings, {
        ruleId: "ENV-08",
        severity: "MEDIUM",
        title: `Weak/default secret value configured for ${entry.key}`,
        evidence: `${filename}:${entry.line} uses "${entry.value}"`,
        fix: `Generate a >= 32-byte cryptographically random secret for ${entry.key}.`,
      });
    }
  }

  // ENV-09: Dangerous runtime env flags
  for (const entry of envEntries) {
    if (
      (entry.key === "NODE_TLS_REJECT_UNAUTHORIZED" && entry.value === "0") ||
      (entry.key === "SKIP_ENV_VALIDATION" && /^(1|true)$/i.test(entry.value)) ||
      (entry.key === "DISABLE_AUTH" && /^(1|true)$/i.test(entry.value))
    ) {
      addFinding(findings, {
        ruleId: "ENV-09",
        severity: "MEDIUM",
        title: `Dangerous runtime security bypass flag ${entry.key}=${entry.value}`,
        evidence: `${filename}:${entry.line} enables ${entry.key}=${entry.value}`,
        fix: `Remove ${entry.key}=${entry.value} so TLS and startup env/auth enforcement stay active.`,
      });
    }
  }

  // ENV-10: Undocumented code env reads or missing .env.example
  if (sourceText && !exampleEnvText) {
    const codeKeys = extractCodeEnvReads(sourceText).filter((k) => k !== "NODE_ENV");
    if (codeKeys.length > 0) {
      addFinding(findings, {
        ruleId: "ENV-10",
        severity: "LOW",
        title: "Code reads env variables without an accompanying .env.example contract",
        evidence: `Code reads: ${codeKeys.slice(0, 6).join(", ")}`,
        fix: "Commit a sanitized .env.example and validate required keys at startup.",
      });
    }
  }

  const penalty = findings.reduce((acc, f) => acc + (SEVERITY_PENALTY[f.severity] || 5), 0);
  const riskScore = Math.min(100, penalty);
  const readinessScore = Math.max(0, 100 - riskScore);
  const hasBlocker = findings.some((f) => f.severity === "CRITICAL" || f.severity === "HIGH");
  const verdict = hasBlocker || riskScore >= 30 ? "BLOCK" : findings.length > 0 ? "WARN" : "ALLOW";
  const latencyMs = Number((performance.now() - start).toFixed(2));

  return {
    ok: true,
    verdict,
    riskScore,
    readinessScore,
    latencyMs,
    findingsCount: findings.length,
    summary: {
      envKeysCount: envEntries.length,
      exampleKeysCount: exampleEntries.length,
      codeKeysCount: extractCodeEnvReads(sourceText).length,
      critical: findings.filter((f) => f.severity === "CRITICAL").length,
      high: findings.filter((f) => f.severity === "HIGH").length,
      medium: findings.filter((f) => f.severity === "MEDIUM").length,
      low: findings.filter((f) => f.severity === "LOW").length,
    },
    findings,
  };
}

export function compareEnvDrift({ envText = "", exampleEnvText = "", sourceText = "" } = {}) {
  const start = performance.now();
  const envEntries = parseEnvPairs(envText);
  const exampleEntries = parseEnvPairs(exampleEnvText);
  const envKeys = new Set(envEntries.map((e) => e.key));
  const exampleKeys = new Set(exampleEntries.map((e) => e.key));
  const codeKeys = extractCodeEnvReads(sourceText).filter((k) => k !== "NODE_ENV");

  const missingInExample = [...envKeys].filter((k) => !exampleKeys.has(k));
  const missingInEnv = [...exampleKeys].filter((k) => !envKeys.has(k));
  const undocumentedInCode = codeKeys.filter((k) => !exampleKeys.has(k));
  const unmaskedInExample = exampleEntries
    .filter((e) => SENSITIVE_KEY_RE.test(e.key) && !isPlaceholderValue(e.value))
    .map((e) => e.key);

  const audit = auditEnvBundle({ envText, exampleEnvText, sourceText });
  const driftCount =
    missingInExample.length +
    missingInEnv.length +
    undocumentedInCode.length +
    unmaskedInExample.length;

  return {
    ok: true,
    verdict: driftCount > 0 || audit.verdict === "BLOCK" ? "BLOCK" : "ALLOW",
    driftSafe: driftCount === 0 && audit.verdict !== "BLOCK",
    driftCount,
    latencyMs: Number((performance.now() - start).toFixed(2)),
    missingInExample,
    missingInEnv,
    undocumentedInCode,
    unmaskedInExample,
    findings: audit.findings,
  };
}

export function hardenEnvConfig({
  envText = "",
  exampleEnvText = "",
  sourceText = "",
  gitignoreText = "",
} = {}) {
  const preAudit = auditEnvBundle({ envText, exampleEnvText, sourceText, gitignoreText });
  const envEntries = parseEnvPairs(envText);
  const exampleEntries = parseEnvPairs(exampleEnvText);
  const codeKeys = extractCodeEnvReads(sourceText).filter((k) => k !== "NODE_ENV");

  const allKeys = [...new Set([...envEntries.map((e) => e.key), ...exampleEntries.map((e) => e.key), ...codeKeys])];
  const sanitizedLines = [];
  const safeKeysForValidator = [];

  for (const rawKey of allKeys) {
    const fixedKey =
      PUBLIC_PREFIX_RE.test(rawKey) && SENSITIVE_KEY_RE.test(rawKey) && !SAFE_PUBLIC_KEY_RE.test(rawKey)
        ? rawKey.replace(PUBLIC_PREFIX_RE, "")
        : rawKey;
    safeKeysForValidator.push(fixedKey);
    const placeholder = SENSITIVE_KEY_RE.test(fixedKey) ? `<${fixedKey}>` : "";
    sanitizedLines.push(`${fixedKey}=${placeholder}`);
  }

  const sanitizedExample = sanitizedLines.join("\n") + (sanitizedLines.length ? "\n" : "");
  const hardenedGitignore = [
    ".env",
    ".env.*",
    "!.env.example",
    "!.env.test.example",
  ].join("\n") + "\n";

  const requiredList = JSON.stringify(safeKeysForValidator, null, 2);
  const validatorSnippet = `// Auto-generated by EnvGuard x402 (https://envguard.psyverse.fun)
const PUBLIC_PREFIX = /^(NEXT_PUBLIC_|VITE_|EXPO_PUBLIC_|REACT_APP_|PUBLIC_)/;
const SENSITIVE = /(SECRET|PRIVATE|SERVICE_ROLE|DATABASE_URL|WEBHOOK|PASSWORD|API_KEY|TOKEN)/i;
const WEAK = new Set(["changeme", "secret", "dev-secret", "123456", "your-secret-here"]);

export function validateRuntimeEnv(env = process.env) {
  const required = ${requiredList};
  const errors = [];
  for (const key of required) {
    const val = String(env[key] || "").trim();
    if (!val) errors.push("Missing required env var: " + key);
    if (PUBLIC_PREFIX.test(key) && SENSITIVE.test(key)) errors.push("Secret exposed via public prefix: " + key);
    if (SENSITIVE.test(key) && WEAK.has(val.toLowerCase())) errors.push("Weak default secret for: " + key);
  }
  if (env.NODE_TLS_REJECT_UNAUTHORIZED === "0") errors.push("NODE_TLS_REJECT_UNAUTHORIZED=0 is forbidden");
  if (errors.length) throw new Error("EnvGuard boot check failed:\\n" + errors.join("\\n"));
  return true;
}
`;

  const postAudit = auditEnvBundle({
    exampleEnvText: sanitizedExample,
    gitignoreText: hardenedGitignore,
  });

  return {
    ok: true,
    preAudit: { verdict: preAudit.verdict, riskScore: preAudit.riskScore, findingsCount: preAudit.findingsCount },
    postAudit: { verdict: postAudit.verdict, riskScore: postAudit.riskScore, findingsCount: postAudit.findingsCount },
    sanitizedExample,
    hardenedGitignore,
    validatorSnippet,
  };
}

export function getSampleEnvAudit(scenario = "client_bundle_leak") {
  if (scenario === "dockerfile_arg_secret") {
    return auditEnvBundle({
      dockerfileText: `FROM node:20-alpine
ARG OPENAI_API_KEY=sk-live-abc1234567890xyz
ENV STRIPE_SECRET_KEY=sk_live_9876543210abcdef
COPY .env /app/.env
`,
      sourceText: `'use client';
export function Widget() {
  return process.env.DATABASE_URL;
}
`,
    });
  }
  if (scenario === "clean_nextjs_env") {
    return auditEnvBundle({
      envText: `NEXT_PUBLIC_APP_URL=https://envguard.psyverse.fun
DATABASE_URL=postgres://app:strong_random_secret_987654@db.internal:5432/app
STRIPE_WEBHOOK_SECRET=whsec_local_random_32_byte_token_value
`,
      exampleEnvText: `NEXT_PUBLIC_APP_URL=https://example.com
DATABASE_URL=<DATABASE_URL>
STRIPE_WEBHOOK_SECRET=<STRIPE_WEBHOOK_SECRET>
`,
      gitignoreText: `.env
.env.*
!.env.example
`,
      sourceText: `import "server-only";
export const dbUrl = process.env.DATABASE_URL;
`,
    });
  }
  return auditEnvBundle({
    envText: `NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY=eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9
STRIPE_WEBHOOK_SECRET=changeme
NODE_TLS_REJECT_UNAUTHORIZED=0
`,
    exampleEnvText: `NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY=sb_secret_live_token_1234567890
OPENAI_API_KEY=sk-live-1234567890abcdef1234
`,
    sourceText: `export const stripeKey = process.env.STRIPE_SECRET_KEY || "sk_live_fallback1234567890";
export const pubKey = process.env.NEXT_PUBLIC_ADMIN_KEY;
`,
    gitignoreText: `node_modules/
dist/
`,
  });
}

export function getSampleEnvDrift(scenario = "env_schema_drift") {
  if (scenario === "clean_nextjs_env") {
    return compareEnvDrift({
      envText: "DATABASE_URL=postgres://localhost/app\nRESEND_API_KEY=re_123\n",
      exampleEnvText: "DATABASE_URL=<DATABASE_URL>\nRESEND_API_KEY=<RESEND_API_KEY>\n",
      sourceText: "const db = process.env.DATABASE_URL; const mail = process.env.RESEND_API_KEY;",
    });
  }
  return compareEnvDrift({
    envText: "DATABASE_URL=postgres://user:pass@host/db\nSTRIPE_SECRET_KEY=sk_test_123\n",
    exampleEnvText: "DATABASE_URL=<DATABASE_URL>\nOPENAI_API_KEY=sk-live-1234567890abcdef1234\n",
    sourceText: "const a = process.env.DATABASE_URL; const b = process.env.BILLING_WEBHOOK_SECRET;",
  });
}

export function getSampleEnvHarden(scenario = "client_bundle_leak") {
  if (scenario === "clean_nextjs_env") {
    return hardenEnvConfig({
      envText: "NEXT_PUBLIC_APP_URL=https://envguard.psyverse.fun\nDATABASE_URL=postgres://localhost/app\n",
      exampleEnvText: "NEXT_PUBLIC_APP_URL=https://example.com\nDATABASE_URL=<DATABASE_URL>\n",
      gitignoreText: ".env\n.env.*\n!.env.example\n",
    });
  }
  return hardenEnvConfig({
    envText: "NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY=secret123\nJWT_SECRET=changeme\n",
    exampleEnvText: "OPENAI_API_KEY=sk-live-1234567890abcdef1234\n",
    sourceText: "const key = process.env.RESEND_API_KEY;",
    gitignoreText: "node_modules/\n",
  });
}

export function generateEnvFixtures({ scenario = "all" } = {}) {
  const catalog = {
    client_bundle_leak: {
      name: "NEXT_PUBLIC_ Secret + Fallback Key + Missing .gitignore",
      expectedVerdict: "BLOCK",
      audit: getSampleEnvAudit("client_bundle_leak"),
    },
    dockerfile_arg_secret: {
      name: "Dockerfile ARG/ENV Secret + Client Component Leak",
      expectedVerdict: "BLOCK",
      audit: getSampleEnvAudit("dockerfile_arg_secret"),
    },
    env_schema_drift: {
      name: ".env vs .env.example Schema Drift + Undocumented Code Key",
      expectedVerdict: "BLOCK",
      drift: getSampleEnvDrift("env_schema_drift"),
    },
    clean_nextjs_env: {
      name: "Clean Server-Only Env Config & .gitignore",
      expectedVerdict: "ALLOW",
      audit: getSampleEnvAudit("clean_nextjs_env"),
    },
  };
  if (scenario && scenario !== "all" && catalog[scenario]) {
    return { ok: true, fixturesCount: 1, fixtures: { [scenario]: catalog[scenario] } };
  }
  return { ok: true, fixturesCount: Object.keys(catalog).length, fixtures: catalog };
}

export function scanEnvDirectory(dirPath = ".") {
  const abs = path.resolve(dirPath);
  const readIf = (rel) => {
    const full = path.join(abs, rel);
    return fs.existsSync(full) && fs.statSync(full).isFile() ? fs.readFileSync(full, "utf8") : "";
  };
  const envText = readIf(".env") || readIf(".env.local");
  const exampleEnvText = readIf(".env.example") || readIf(".env.local.example");
  const gitignoreText = readIf(".gitignore");
  const dockerfileText = readIf("Dockerfile");

  const sourceParts = [];
  const exts = new Set([".js", ".mjs", ".ts", ".tsx", ".jsx", ".py"]);
  const skip = new Set(["node_modules", ".git", ".next", "dist", "build", ".vercel"]);
  function walk(cur, depth = 0) {
    if (depth > 3 || sourceParts.join("\n").length > 180000) return;
    for (const ent of fs.readdirSync(cur, { withFileTypes: true })) {
      if (skip.has(ent.name)) continue;
      const p = path.join(cur, ent.name);
      if (ent.isDirectory()) walk(p, depth + 1);
      else if (exts.has(path.extname(ent.name))) {
        try {
          sourceParts.push(fs.readFileSync(p, "utf8").slice(0, 12000));
        } catch {
          // ignore unreadable files
        }
      }
    }
  }
  if (fs.existsSync(abs) && fs.statSync(abs).isDirectory()) walk(abs);

  return {
    directory: abs,
    ...auditEnvBundle({
      envText,
      exampleEnvText,
      gitignoreText,
      dockerfileText,
      sourceText: sourceParts.join("\n"),
    }),
  };
}
