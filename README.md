# control-plane-lab

[![CI](https://github.com/mueezahmed455/control-plane-lab/actions/workflows/ci.yml/badge.svg)](https://github.com/mueezahmed455/control-plane-lab/actions/workflows/ci.yml)

Zero-dependency, pure TypeScript deterministic engines for Node.js 24+ (native erasable syntax — no `enum`, `namespace`, or parameter properties).

## Scope

This repository is the standalone pure-TS deterministic engine package tested with `node:test`. The companion portfolio site hosts the Next.js interactive UI and Vitest suite separately.

## Modules

- **`src/policy.ts`** — Deterministic policy evaluator (`ALLOW` / `REQUIRE_APPROVAL` / `DENY`) with role checks, required scopes, exact string constraints, numeric `min`/`max` bounds, SHA-256 policy hash, and deny-by-default fallback.
- **`src/retrieval.ts`** — Cosine similarity with strict dimension, finite-value, empty-vector, and zero-norm checks, plus deterministic threshold pruning and `topK` ranking.
- **`src/guard.ts`** — Defensive static input screening for prompt-injection overrides, hidden comment directives, SSRF network/metadata/scheme literals, secret exfiltration, and path traversal. Returns structured `{ severity, rule, category, match }` findings. **Defensive screening only** — pair with runtime isolation and egress controls.
- **`src/matcher.ts`** — Deterministic price-time-priority integer-tick order book supporting `LIMIT` and `MARKET` bids/asks, emitting exact integer trades and balanced double-entry ledger legs (`CASH` and `BASE`, verified `Σ debits == Σ credits`).

## Usage

Requires Node.js >= 24. No installation step is needed.

```bash
npm test
npm run demo
```

## License

MIT — Copyright (c) 2027 Mueez Ahmed.
