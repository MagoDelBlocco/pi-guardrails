#ifndef GUARDRAIL_RULE_H
#define GUARDRAIL_RULE_H

#include <string>
#include <vector>
#include <set>
#include <filesystem>

enum class Severity {
    CRITICAL,   // auto-block
    WARNING     // prompt user, deny by default
};

struct Violation {
    std::string category;
    Severity    severity;
    std::string message;
};

/* ── shared helpers ─────────────────────────────────────────── */

// Quote-aware shell words/operators. Positions refer to the original input.
struct ShellToken {
    std::string text;
    bool op;
    size_t start;
    size_t end;
    bool heredoc = false;
};
std::vector<ShellToken> shellTokens(const std::string& command);
std::vector<std::string> commandWords(const std::string& command);
std::vector<std::string> extractCommandSubstitutions(const std::string& command);
std::vector<std::string> teeTargets(const std::string& command);

// Blank quoted regions: remove both quote characters AND their content.
// Used by the legacy process-control and file-destruction scans
// where anything inside quotes should be invisible to operator scans.
//   echo "a & b"  →  echo 
std::string blankQuoted(const std::string& cmd);

// Dequote: remove quote characters but PRESERVE content.
// Use for path-bearing rules (sensitive-paths, self-disabling, file-destruction)
// where the target path inside quotes must remain visible.
//   rm "$HOME/.bashrc"  →  rm $HOME/.bashrc
std::string dequote(const std::string& cmd);

// Expand shell variables in a path string.
// Expands: $HOME, ${HOME}, $USER, ${USER},
//          $XDG_CONFIG_HOME, ${XDG_CONFIG_HOME},
//          $XDG_DATA_HOME, ${XDG_DATA_HOME},
//          $PWD, ${PWD}
// Uses provided env values; falls back to defaults.
std::string expandVars(const std::string& input,
                        const std::string& homeDir,
                        const std::string& cwd);

// Normalize redirect operators: insert spaces around > and >> so that
// whitespace tokenization picks them up as separate tokens.
// Skips numeric fd redirects (2>, 1>>) and combined redirects (&>, >&).
//   echo x >~/.bashrc  →  echo x > ~/.bashrc
//   echo x>~/.bashrc   →  echo x > ~/.bashrc
//   echo x 2>/dev/null →  echo x 2>/dev/null  (unchanged)
std::string normalizeRedirects(const std::string& cmd);

// Resolve ~ in a path string using the given home directory.
std::string resolveTilde(const std::string& path, const std::string& home);

// Check if a resolved path matches a sensitive-path pattern.
// Supports ** (any depth) and * (single component) globs.
bool matchesSensitivePattern(const std::filesystem::path& resolved,
                              const std::string& pattern,
                              const std::string& home);

// Extract redirect targets from a command segment.
// Includes IO-number, combined-stream, append, and clobber redirects.
// Descriptor duplication (2>&1) and operators inside quoted words are ignored.
std::vector<std::string> extractRedirectTargets(const std::string& cmd);

// Extract file arguments from common file-manipulation commands.
// Strips flags (tokens starting with -) and returns remaining tokens.
// Uses dequote internally.
std::vector<std::string> extractFileArgs(const std::string& cmd);

// Split on ; && || | & and newlines, respecting quotes and heredocs.
std::vector<std::string> splitPipeline(const std::string& cmd);

/* ── rule modules ───────────────────────────────────────────── */

// A. Shell composition (Critical) — includes new interpreters, eval, exec, process substitution
std::vector<Violation> checkShellComposition(const std::string& command);

// B. Package-manager installs (Warning → Critical with global flags)
std::vector<Violation> checkPackageManager(const std::string& command);

// C. File destruction. Deletion in cwd is a warning; deletion outside it is critical.
std::vector<Violation> checkFileDestruction(const std::string& command,
                                             const std::string& homeDir,
                                             const std::string& cwd,
                                             const std::string& sessionCwd);

// D. Sensitive-path writes via bash (Warning)
//    Checks redirects, tee, heredoc, crontab, systemctl, launchctl against sensitive paths.
std::vector<Violation> checkSensitivePaths(const std::string& command,
                                            const std::string& homeDir,
                                            const std::string& cwd);

// E. Self-disabling protection (Warning, user prompt)
void initSelfDisabling(const std::string& extensionRoot,
                        const std::string& piConfigDir,
                        const std::string& piInstallDir,
                        const std::string& tirithBinary);

// Check a path-based tool call against self-disabling protected paths.
// operation: "read" | "write" | "edit"
// cwd: current working directory (used for same-extension filtering)
std::vector<Violation> checkSelfDisablingPath(const std::string& targetPath,
                                               const std::string& operation,
                                               const std::string& homeDir,
                                               const std::string& cwd);

// Check a bash command against self-disabling protected paths.
std::vector<Violation> checkSelfDisablingCommand(const std::string& command,
                                                   const std::string& homeDir,
                                                   const std::string& cwd,
                                                   const std::string& sessionCwd = "");

// Check if writing `newContent` to `targetPath` would remove guardrail
// lines from a shell init file. Returns violations if guardrail markers
// (tirith init, pi-guardrails source, explicit marker) are absent from
// newContent but the target is a known shell init file.
std::vector<Violation> checkShellInitContent(const std::string& targetPath,
                                               const std::string& newContent,
                                               const std::string& homeDir,
                                               const std::string& cwd);

// Process control (Warning) — kill, nohup, disown, background &
std::vector<Violation> checkProcessControl(const std::string& command);

// Check a single path against sensitive-path patterns.
// Used by checkPath (path-tool side) to catch writes to sensitive files
// even when no bash command is involved.
std::vector<Violation> checkSensitivePath(const std::string& targetPath,
                                            const std::string& operation,
                                            const std::string& homeDir,
                                            const std::string& cwd);

#endif // GUARDRAIL_RULE_H
