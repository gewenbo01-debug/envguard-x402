# EnvGuard x402 — Deterministic .env, Client-Bundle Secret & Schema Drift Firewall

[![Glama MCP](https://glama.ai/mcp/connectors/io.github.gewenbo01-debug/envguard-x402/badges/score.svg)](https://glama.ai/mcp/connectors/io.github.gewenbo01-debug/envguard-x402)
[![Indexed on TensorBlock MCP Index](https://mcp-index.tensorblock.co/v1/servers/github-gewenbo01-debug-envguard-x402-40514c61/badge.svg)](https://www.tensorblock.co/mcp/servers/github-gewenbo01-debug-envguard-x402-40514c61)


Catch `NEXT_PUBLIC_` / `VITE_` / `EXPO_PUBLIC_` browser-bundle secret leaks, hardcoded fallbacks, `Dockerfile ARG/ENV` baked credentials, missing `.gitignore` rules, and `.env` vs `.env.example` schema drift in `< 5ms` with zero API keys and zero payload retention.

## Links
- **Live App:** [envguard.psyverse.fun](https://envguard.psyverse.fun)
- **Remote MCP:** `https://envguard.psyverse.fun/mcp`
- **All 101 Self-Hosted Kits ($59 Bundle):** [sovereign-ai.psyverse.fun](https://sovereign-ai.psyverse.fun)
- **Direct Settlement:** [psyverse.fun/payment](https://psyverse.fun/payment) (`gewenbo.eth`)

## Paid x402 Endpoints (Base USDC `eip155:8453`)
- `POST /api/env/audit` (`$0.002`) — `.env`, `NEXT_PUBLIC_`/`VITE_` leak, fallback secret, `.gitignore` & `Dockerfile` firewall
- `POST /api/env/drift` (`$0.003`) — 3-way `.env` vs `.env.example` & code `process.env` schema drift comparator
- `POST /api/env/harden` (`$0.003`) — Sanitize `.env.example`, harden `.gitignore` & compile zero-dep `validateRuntimeEnv` boot guard
- `GET /api/env/fixtures` (`$0.002`) — 4 calibrated env secret leak & drift chaos fixtures

## Local CLI & MCP (`stdio`)
```bash
npx -y github:gewenbo01-debug/envguard-x402 --audit --sample
npx -y github:gewenbo01-debug/envguard-x402 --scan-dir .
npx -y github:gewenbo01-debug/envguard-x402 --stdio
```
