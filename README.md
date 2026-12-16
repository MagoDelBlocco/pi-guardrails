# pi-guardrails

Safety guardrails extension for the [pi coding agent](https://github.com/earendil-works/pi-coding-agent). Intercepts `read`, `write`, `edit`, and `bash` tool calls and checks them against security rules implemented in a native C++ addon, plus [tirith](https://gettirith.com) for URL-based security analysis (download-and-execute, cloaking, etc.).

## What It Does

Guardrails prevents the coding agent from performing dangerous operations by classifying each tool call into one of two severity levels:

| Severity     | Behavior                                                          |
| ------------ | ----------------------------------------------------------------- |
| **Critical** | Auto-blocked — the tool call is rejected without user interaction |
| **Warning**  | Prompts the user for confirmation before allowing                 |

## Unattended workers

Set `PI_GUARDRAILS_MODE=deny` in the worker process before loading the
extension to automatically block warnings even with an interactive UI.
The default `interactive` mode asks for confirmation when UI is available.
Headless sessions deny warnings. Unknown nonempty modes also deny warnings.
Critical findings always block. Denials include the rule and count in the
status indicator.

An extension can require denial for its instance by emitting
`guardrails:require-deny` on Pi's event bus with a `ready` callback.
Guardrails acknowledges after checking the loaded native Git classifier.
This request only tightens policy. The `guardrails:blocked` event carries
`toolName` and `categories` for telemetry without command text.

## Rule Modules

### A. Shell Composition (Critical)

Detects nested interpreters and code evaluators that bypass static analysis:

- `bash -c`, `sh -c`, `zsh -c`, `ksh -c`, `dash -c`, `fish -c`
- `python -c`, `python2 -c`, `python3 -c`
- `node -e`, `node --eval`
- `perl -e`, `perl -E`
- `ruby -e`, `ruby -E`
- `php -r`
- `pi` (with subcommands, e.g. `pi run`, `pi install`)
- `eval` (standalone command)
- `exec` (process replacement, not fd redirection)
- Process substitution: `<(...)`, `>(...)`

### B. Process Control (Warning)

Detects commands that manage or background processes:

- `kill`, `killall`, `pkill`
- `nohup`
- `disown`
- Background operator `&` (not `&&`, `&>`, or `>&`)

### C. File Destruction (Warning / Critical)

Deletion commands prompt for approval when their targets resolve inside the session's working directory. Targets outside it, unresolved targets, `find -L -delete`, and deletion through `find -exec` or `xargs` are auto-blocked. Recognized commands include `rm`, `rmdir`, `unlink`, `trash`, `trash-put`, `gio trash`, `git rm`, `git clean`, `find -delete`, and `rsync --delete`. Paths are canonicalized, including symlinks, and compound `cd` commands retain the original session directory as the allowed boundary.

Other destructive file operations remain warning-level:

- `dd`
- `shred`

### D. Package Manager (Warning → Critical)

Detects package installs that can run arbitrary code via postinstall hooks:

- **npm**: `install`, `i`, `ci`, `add` (→ Critical with `-g`/`--global`)
- **yarn**: `install`, `add`
- **pnpm**: `install`, `i`, `add` (→ Critical with `-g`)
- **bun**: `install`, `add`
- **pip/pip3**: `install` (→ Critical with `--user`)
- **uv**: `pip install`, `add`
- **cargo**: `install`
- **gem**: `install`
- **go**: `install`
- **composer**: `install`, `require`
- **npx/pnpx/yarn dlx/bun x**: download-and-execute

### E. Sensitive Paths (Warning)

Detects writes to sensitive system, auth, and config paths via redirects (including `1>`, `2>>`, `&>`, `&>>`, and `>|`), all `tee` outputs, heredoc, `crontab`, `systemctl`, and `launchctl`. Sensitive symlinks and their resolved targets are both checked:

- Shell init: `~/.bashrc`, `~/.zshrc`, `~/.profile`, etc.
- SSH: `~/.ssh/authorized_keys`, `~/.ssh/config`, `~/.ssh/id_*`
- Cloud auth: `~/.aws/credentials`, `~/.config/gcloud/**`, `~/.azure/**`
- Package auth: `~/.npmrc`, `~/.pypirc`, `~/.netrc`, `~/.docker/config.json`
- System: `/etc/**`, `/usr/local/etc/**`, cron files, systemd user units
- Git hooks: `**/.git/hooks/**`

### F. Self-Disabling (Warning)

Prevents the agent from modifying, removing, or bypassing the guardrail extension, pi itself, or tirith:

- **Path-based**: Blocks `write`/`edit` operations on extension files (`addon.node`, `index.ts`, `binding.gyp`, rule sources), pi config directory (`~/.pi/agent`), pi install directory, and tirith binary
- **Bash-based**: Blocks `rm`, `mv`, `cp`, `chmod`, `chown`, `chattr`, `ln`, `truncate`, `dd`, redirects, and `tee` targeting protected paths
- **Shell-init content**: Detects writes to shell init files that would remove guardrail initialization lines (`tirith init`, `pi`, `guardrails` markers)

### G. Path Escape (Warning)

Detects relative paths that use `..` to traverse outside the current working directory when using path-based tools (`read`, `write`, `edit`). Absolute paths are not flagged here — they are caught by the sensitive-path or self-disabling rules.

### H. Git (Warning)

Git mutations and unknown subcommands require approval. Inspection commands such
as `status`, `diff`, `log`, `show`, `blame`, `grep`, and `ls-files` are exempt, as
are listing/query forms of `branch`, `tag`, `config`, `remote`, `stash`, `worktree`,
and `reflog`. Config overrides (`-c`), explicit helper execution, and output-to-file
options still require approval, as do options that launch another program: `--help`
(man page), `git grep -O`, and `git ls-remote --upload-pack`, `--push`, or
`--update-head-ok`. Abbreviated long options are matched by prefix, so `--out`
cannot slip past `--output`. Classification handles quoted executables,
absolute executable paths, common wrappers (`sudo`, `env`, `command`), pipelines,
and command substitutions. Comments, quoted examples, and literal heredoc text
are not treated as Git invocations. Without an interactive UI, warnings are denied.
Other critical violations in the same command still take precedence.

### I. Read Before Write (Critical)

Existing files must be read successfully before `write` or `edit` can modify them.
Successful writes also permit subsequent edits; failed or denied calls do not.
Tracking is scoped to the session and normalizes Pi's `@` prefix, Unicode spaces,
relative paths, and symlinks before comparison.

### J. Tirith URL Security (Critical / Warning)

When [tirith](https://gettirith.com) is installed (`which tirith`), every bash command is additionally checked via `tirith check --json --non-interactive`. This covers patterns the native rules don't catch:

- **Download-and-execute**: `curl ... | sh`, `wget ... | bash`, etc.
- **URL cloaking detection**: URLs that serve different content to bots vs browsers
- **Known-bad URL scoring**: tiered risk scoring against threat intelligence
- **MITRE ATT&CK mapping**: findings include technique IDs (e.g., T1059.004)

Tirith findings are mapped to guardrail severity (`HIGH`/`CRITICAL` → critical, others → warning) and merged with native violations before the final decision.

## Architecture

```
index.ts                          ← TypeScript extension entry point
  │                               ← hooks pi.on("tool_call")
  │                               ← merges native + tirith violations
  ├── native/build/Release/addon  ← C++ native addon (Node-API)
  │     addon.cpp                 ← NAPI bindings: init, checkPath, checkCommand, checkShellInitContent
  │     rules/
  │       rule.h                  ← Shared types (Violation, Severity) and declarations
  │       helpers.cpp             ← blankQuoted, dequote, splitPipeline, resolveTilde, glob matching
  │       shell-words.cpp         ← Shared quote-aware words, redirects, substitutions, tee operands
  │       shell-composition.cpp   ← Rule A
  │       process-control.cpp     ← Rule B
  │       file-destruction.cpp    ← Rule C
  │       package-manager.cpp     ← Rule D
  │       sensitive-paths.cpp     ← Rule E
  │       self-disabling.cpp      ← Rule F
  │     binding.gyp               ← node-gyp build configuration
  │     package.json              ← native addon dependencies (node-addon-api)
  │
  └── tirith (external binary)    ← URL security analysis via `tirith check`
      package.json                ← Extension metadata and pi extension entry
      tests/guardrails.test.js    ← Native rule test suite (node:test)
      tests/index.test.js         ← TypeScript-layer tests (read-before-write, via jiti)
      tests/security.test.js      ← Security regressions and Git approval coverage
```

### Pipeline Splitting

Commands are split on `;`, `&&`, `||`, `|`, `&`, and newlines, respecting quotes,
comments, substitutions, and heredoc bodies. Substitution commands are checked
recursively. Literal `cd` targets update the possible working directories used
for path checks; the original directory is retained to account for failed `cd`
and branches. Changing directory does not grant the extension-authoring exemption.

### JSON Output

The native addon and tirith both return JSON strings:

- `"null"` — no violations
- `[{ "category": "...", "severity": "critical"|"warning", "message": "..." } ]` — one or more violations

## Known Limitations

Guardrails is a **denylist** of known-dangerous patterns, not a sandbox. It raises
the cost of an unsafe action and catches the common cases, but a determined or
adversarial command can still reach execution. Known gaps include:

- **Alternate code execution vectors** not covered by the shell-composition rule:
  `awk 'BEGIN{system(...)}'`, `find ... -exec`, `xargs`, `make`,
  `ssh host cmd`, and runners like `tsx` / `ts-node` / `deno`.
- **Partial shell analysis.** The tokenizer is not a complete shell interpreter.
  Functions, aliases, arbitrary wrappers, runtime expansions, and complex
  control flow can hide execution. Working-directory analysis is conservative
  and can prompt for paths in branches that will not execute. Unresolved `cd`
  targets and analysis limits require manual approval.
- **Static analysis only.** Variable indirection, here-strings, and runtime-built
  command strings can hide a target path or operator from the pattern matchers.
- **Tirith degrades open.** If tirith is missing, errors, or returns an
  unexpected shape, its URL-analysis layer is skipped (a warning is logged) and
  the native rules still apply.

Treat guardrails as defense-in-depth, not a guarantee.

## Prerequisites

- **Node.js** (for the extension runtime)
- **tirith** (optional but recommended) — install from [gettirith.com](https://gettirith.com). The extension auto-detects it via `which tirith` and gracefully degrades if missing.

## Building

```bash
cd native
npm install        # installs node-addon-api
npm run build      # node-gyp rebuild
```

The compiled addon is placed at `native/build/Release/addon.node`.

## Tirith Integration

The extension runs `tirith check --json --non-interactive <command>` as an asynchronous child process for bash calls that pass native critical checks. Pi awaits Tirith's verdict before bash executes, while its event loop remains responsive. The check retains a 10-second timeout; on timeout or failure, the extension logs a warning and continues with native analysis. Tirith's block and warning exit codes (1 and 2) are handled normally — JSON findings are parsed from stdout.

Tirith findings are mapped to guardrail severity:

| Tirith severity | Guardrail severity      |
| --------------- | ----------------------- |
| `HIGH`          | `critical` (auto-block) |
| `CRITICAL`      | `critical` (auto-block) |
| `MEDIUM`        | `warning` (user prompt) |
| `LOW`           | `warning` (user prompt) |

No shell profile changes are needed — the extension acts as the tirith integration layer.

## Terminal Status

On Pi 1.5.1 and later, warning-level confirmations report `blocked` with `kind=permission` through Pi’s OSC 7501 support. The status follows the confirmation dialog, and the terminal chooses how to display it.

## Testing

```bash
node --test 'tests/*.test.js'
```

`tests/guardrails.test.js` covers all native rule modules with positive cases,
negative cases (no false positives), severity levels, edge cases, JSON output
format, multi-rule commands, pipeline splitting, and path escape checks.
`tests/index.test.js` drives the TypeScript `tool_call` hook (via jiti) to verify
the session-scoped read-before-write tracking.

## Installation

This extension is loaded automatically by pi when placed in the pi extensions directory. The `package.json` declares the extension entry point:

```json
{
  "pi": {
    "extensions": ["./index.ts"]
  }
}
```

## License

MIT — see [LICENSE](LICENSE).
