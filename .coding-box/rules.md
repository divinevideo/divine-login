# Coding-Box Rules for divine-login

## Repository Overview

`divine-login` (`@divinevideo/login`) is a TypeScript/JavaScript OAuth client library for Divine authentication and Nostr signing via REST RPC (`keycast`).

Key files and directories:
- `src/`: TypeScript library source compiled by `tsup` into CJS (`dist/index.js`), ESM (`dist/index.mjs`), IIFE (`dist/index.global.js`), and declaration files (`dist/index.d.ts`).
- `tests/`: Vitest unit test suite covering OAuth PKCE flows, token handling, and Nostr RPC signing.
- `package.json` and `package-lock.json`: npm package manifest and lockfile.
- `tsconfig.json`: TypeScript compiler configuration.
- `docs/`: Library usage and protocol documentation.

## Offline Validation Commands

Coding-Box installs dependencies during baseline seeding using `npm ci --ignore-scripts` against `package-lock.json` and then executes all checks offline (`--network=none`):

1. `npm run lint` (`biome check src/`)
2. `npx vitest run --no-cache` (avoids writing cache to read-only `node_modules/.vite`)
3. `npm run build` (`tsup src/index.ts --format cjs,esm,iife --dts --global-name DivineLogin`)

All three checks match `.github/workflows/ci.yml` and must pass without network access. Do not commit generated `dist/` build output (it is gitignored and built on publish).

## CI-Only Checks (Not Run Inside Coding-Box)

- Semantic PR title validation (`.github/workflows/semantic_pr.yml`): use a Conventional Commits PR title such as `fix(deps): ...`, `fix: ...`, or `chore: ...`.
- npm package publication (`prepublishOnly`) is not run in Coding-Box.

## Protected Test Paths and Diff Scope

- Existing files under `tests/**` are protected (`protectedTestPaths`). Do not weaken, skip, or modify existing test files to make a failing check pass.
- You may add a new test file under `tests/` when a bug fix or security remediation needs regression coverage.
- Keep diffs tightly scoped to the issue: respect the 16 KiB patch and 500 changed-line budgets. Do not modify `.github/workflows/` or unrelated docs unless explicitly required.

## Security and Dependency Remediation Guidelines

- For npm dependency updates, keep `package.json` and `package-lock.json` minimal and consistent so `npm ci --ignore-scripts` remains deterministic and offline-safe.
- Preserve OAuth PKCE state/verifier validation, redirect URI checks, and token/key handling invariants. Never log, echo, or commit OAuth tokens, client secrets, or Nostr private keys.
- Avoid introducing runtime dependencies (currently `dependencies` is empty and `nostr-tools` is an optional peer dependency) unless the issue explicitly calls for one.
- Keep `exports` (`dist/index.js`, `dist/index.mjs`, `dist/index.d.ts`, `dist/index.global.js`) backwards compatible.

## Code Style and Review Expectations

- Format and lint TypeScript sources with Biome (`npm run lint`); avoid introducing `biome-ignore` suppressions unless strictly necessary and explained.
- Keep public API types strict under `tsconfig.json` without `any` leaks in exported interfaces or return types.
- Ensure all Vitest tests are deterministic, self-contained, and do not rely on live Keycast servers, system clocks without fakes, or external network requests.
- Write clear, concise commit and pull request descriptions that explain the root cause, the chosen fix, and what was verified.

