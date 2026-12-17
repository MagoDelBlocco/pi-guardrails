# guardrails

## Orientation

Pi extension (repo `pi-guardrails`) that intercepts `read`, `write`, `edit`, and
`bash` tool calls and blocks or prompts on dangerous operations. Pi loads it from
this directory via `package.json` → `pi.extensions: ["./index.ts"]`. The code is
a TypeScript orchestrator (`index.ts`) and a C++ Node-API addon (`native/`) that
classifies paths and shell commands. Severity is policy: `critical` auto-blocks,
`warning` asks; no UI or any `PI_GUARDRAILS_MODE` other than `interactive` denies
warnings. This is a denylist, not a sandbox.

## Commands

Build the addon (the only build):

```bash
cd native
npm install
npm run build          # node-gyp rebuild -> native/build/Release/addon.node
```

`native/binding.gyp` compiles 9 C++17 sources. The root `package.json` has no
scripts. Pi loads `index.ts` through jiti; nothing compiles it ahead of time.

Tests use Node's runner. Build first because the tests `require` the addon.

```bash
node --test 'tests/*.test.js'
node --test tests/security.test.js
node --test --test-name-pattern='git approval' tests/security.test.js
```

No lint, format, type-check, or CI config exists. No `tsconfig.json`; `typescript`
is not installed.

## Architecture

1. `index.ts` registers `tool_call`, `tool_result`, `session_start`, and
   `guardrails:require-deny`. At module load it resolves the extension root,
   `getAgentDir()`, and the `pi` install directory (`which pi`, then walk up to
   `package.json`), then calls `native.init(extensionRoot, piConfigDir,
   piInstallDir)` once; C++ caches those protected paths.
2. Path tools call `native.checkPath(cwd, path, operation, homeDir)` for
   cwd-escape, self-disabling, and sensitive-path checks. `write`/`edit` also
   consult the TypeScript read-before-write ledger; `write` passes content to
   `native.checkShellInitContent`.
3. Bash calls `native.checkCommand(command, homeDir, cwd)`. Critical findings
   block immediately; warnings prompt when interactive and deny otherwise.
4. Native entry points (`native/addon.cpp`) return JSON: `"null"` or
   `[{category, severity, message}]`. `analyzeCommand` splits pipelines, tracks
   `cd` and literal `NAME=value` assignments, and calls the rule modules. The Git
   classifier `readOnlyGit` lives in `addon.cpp`, not `rules/`.
5. Rules: `shell-composition.cpp`, `process-control.cpp`, `file-destruction.cpp`,
   `package-manager.cpp`, `sensitive-paths.cpp`, `self-disabling.cpp`. Contract
   in `rules/rule.h`; tokenizer in `rules/shell-words.cpp` and `rules/helpers.cpp`.
   `README.md` §Rule Modules is authoritative.
6. Warnings use the `ConfirmComponent` overlay in `index.ts`, fall back to
   `ctx.ui.confirm`, and report `blocked`/`kind=permission` for OSC 7501.
   `askConfirm` returns false without UI.

## Conventions

- Native entry points validate args with `argsAreStrings`, return `"null"` on bad
  input, and never throw; the build defines `NAPI_DISABLE_CPP_EXCEPTIONS`.
- Categories are lowercase and hyphenated (`file-destruction`,
  `read-before-write`, `shell-analysis`). File-local C++ helpers live in an
  anonymous namespace; public rule functions are declared in `rules/rule.h`.
- A new native rule touches four places: new `native/rules/*.cpp`, declaration in
  `rule.h`, entry in `binding.gyp` `sources`, and a call from `analyzeCommand`
  (bash) or `CheckPath` (paths) in `addon.cpp`. Rebuild, then add cases to
  `tests/guardrails.test.js`.
- The addon loads through `createRequire` because jiti cannot load `.node` files.
  Do not replace that with a normal import.
- Fail closed: `parseViolations` turns invalid native JSON into a warning.
  Event-bus and UI failures in `autoBlock` are caught so they cannot undo a block.
- Tests use `node:test`/`assert.strict`. `tests/guardrails.test.js` drives the
  compiled addon against temp dirs; `tests/security.test.js` holds Git, parsing,
  and deletion regressions; `tests/index.test.js` loads `index.ts` via jiti and
  drives real hooks with a fake `pi`/`ctx`. Native code is not mocked.

## Gotchas

- `index.ts` requires `native/build/Release/addon.node` unconditionally at load;
  a missing or stale build crashes the extension and tests. `native/build/` and
  `*.node` are gitignored; never hand-edit the binary.
- A running Pi session keeps the loaded extension and addon; changes require a Pi
  restart (inferred from module-load initialization, not documented).
- Read-before-write is TypeScript state. Record paths only on successful
  `tool_result` for read/write/edit; denied or failed calls must not count.
  `session_start` clears the set. `toolPath` strips one `@` and normalizes Unicode
  spaces; `normalizePath` expands `~`, resolves against cwd, and realpaths
  symlinks. `tests/index.test.js` pins this.
- Self-disabling protects `index.ts`, `native/addon.cpp`, `native/binding.gyp`,
  `native/rules/`, `addon.node`, all of `~/.pi/`, and the `pi` install directory.
  Path tools are exempt for the same extension or the extensions root; bash uses
  the stricter same-extension test. Paths are cached by `native.init`, so changing
  `PI_CODING_AGENT_DIR` needs a reload.
- `PI_GUARDRAILS_MODE`: unset/`interactive` prompts; any other non-empty value
  denies warnings. Headless (`!ctx.hasUI || !ctx.ui`) also denies warnings.
  `guardrails:require-deny` can only tighten.
- If the extension is loaded in your session, it inspects your bash calls:
  `node -e`, `python -c`, `bash -c`, `eval`, and `pi` subcommands are critical.
  Use a script file or the test runner.
- Tests import `jiti` and `@earendil-works/*` from root `node_modules`; these are
  lockfile transitives of the `pi-coding-agent` peer, not direct `package.json`
  dependencies. `index.ts` imports `@earendil-works/pi-tui` although only
  `pi-coding-agent` is a declared peer; the host supplies it.
- `.gitignore` ignores all `*.js`, then re-includes `tests/**/*.js` and
  `notifications.js`. New JS outside `tests/` is untracked unless excepted.
