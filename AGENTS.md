# AGENTS.md

Guidance for AI coding agents working in this repo. Humans: see `README.md`.

## What this is

`opencode-hook-safety` is an OpenCode V2 **server plugin**. It reviews agent actions (shell
commands, file reads/edits, web fetches, MCP tools) before they run, using a denylist and an
optional model classifier. It is a safety control, so **bias every change toward failing closed**.

- Single source file: `.opencode/plugins/hook-safety.ts` (shipped as TypeScript, loaded directly
  by OpenCode, no build step).
- Tests: `test/hook-safety.test.mjs` (Node's built-in test runner).
- Package entry (`exports["."]`) points at the plugin file.

## Commands

```sh
npm ci            # install exactly what the lockfile says
npm run check     # typecheck (tsc --noEmit) + tests; this is what CI runs
npm run typecheck
npm test
```

Requires Node >= 24. CI runs `npm run check` on ubuntu and windows, Node 24 and 26. Run it
before proposing a commit; it takes a few seconds.

## Architecture (layered, cheapest check first)

1. `permissions` in `opencode.json`: deterministic config. A configured `deny` never reaches
   the plugin.
2. `RULES` in the plugin: regex denylist/asklist keyed by permission action. `"*"` applies to
   every action.
3. Classifier (off by default): one model call judging intent. Errors fail closed to `ask`.

Hooks registered in `setup`: `shell` `create.before`, `permission` `evaluate`, `session`
`context`, `tool` `execute.before`. Every decision is written to plugin storage under `audit/`
and to the log.

## Rules for changing behavior

- **Never make the plugin more permissive silently.** A classifier must never produce `allow`
  on its own failure, and by default must not relax a configured `ask`.
- A `deny` is final; do not add code paths that downgrade one.
- `shell` rule resources are scanner-produced subcommand strings, not the raw command line.
  Anchor shell regexes accordingly (`^rm(\s|$)`).
- Paths arrive normalised with `/` and match case-insensitively on Windows. Write rules that
  work with both `/` and `\`.
- Every new rule needs a test that shows it blocks the target **and** a test that it does not
  over-match (see `the secret rules do not over-match`). Over-blocking `.env.example` or
  `process.env` is a real regression.
- Options can come from plugin `options` or `HOOK_SAFETY_<NAME>` env vars; keep both working
  and update the Options section of `README.md` when adding one.

## Testing notes

Tests drive the hooks through a stub `ctx` (`makeCtx` in the test file). They do not run
OpenCode, so they cannot catch changes in how the host calls hooks or shapes events. After a
`@opencode/plugin` bump, typecheck is the main signal for API drift; for anything touching hook
semantics, say so and suggest a manual run in a real OpenCode session.

## Dependencies

- `@opencode/plugin` stays in `dependencies`. OpenCode's plugin docs prescribe this, and the
  host resolves `@opencode/plugin` imports to its own copy at load time. Do not move it to
  peer/dev dependencies without testing an install into a real OpenCode setup.
- `package.json` has `overrides` for `tar`, `cross-spawn`, `glob` and `minimatch` to clear
  security alerts on transitive deps. Re-check them when bumping `@opencode/plugin`; remove an
  override once the parent ships a patched version. Overrides only affect this repo's lockfile,
  not consumers.
- Dependabot opens weekly PRs (patch and minor grouped, majors separate). Keep the lockfile
  committed; CI uses `npm ci`.

## Git and GitHub

- Use the GitHub CLI (`gh`) for all GitHub operations: PRs, issues, checks, merges.
- Work on a branch and open a PR; do not push to `main`.
- The CI check must pass on all four matrix jobs before merging.
- Do not commit `.env*` files (the repo guards these for agents; `.gitignore` already excludes
  them) or `.opencode/opencode.local.json*`.

## Docs

Keep `README.md` in step with behavior changes (Options, Behaviour, "What this does NOT protect
against"). Do not overstate what the plugin protects: it gates actions that pass through
OpenCode's permission layer and is not a sandbox.
