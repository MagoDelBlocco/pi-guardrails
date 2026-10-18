#include <napi.h>
#include <cstdio>
#include <map>
#include <string>
#include <vector>
#include <filesystem>
#include "rules/rule.h"

namespace {

// Convert a Severity enum to a JSON-friendly string.
static std::string severityToString(Severity s) {
    switch (s) {
        case Severity::CRITICAL: return "critical";
        case Severity::WARNING:  return "warning";
    }
    return "unknown";
}

// Serialize a single Violation to JSON.
static std::string violationToJson(const Violation& v) {
    std::string escaped;
    escaped.reserve(v.message.size() + 16);
    for (char c : v.message) {
        unsigned char u = static_cast<unsigned char>(c);
        if (c == '"')  escaped += "\\\"";
        else if (c == '\\') escaped += "\\\\";
        else if (c == '\n') escaped += "\\n";
        else if (c == '\r') escaped += "\\r";
        else if (c == '\t') escaped += "\\t";
        else if (u < 0x20) {
            // JSON forbids raw control characters in string literals.
            // Messages embed attacker-controlled paths/commands, so any
            // control char (\f, \x01, ...) must be \u-escaped or the
            // TS-side JSON.parse throws.
            char buf[8];
            std::snprintf(buf, sizeof(buf), "\\u%04x", u);
            escaped += buf;
        }
        else escaped += c;
    }
    return "{\"category\":\"" + v.category +
           "\",\"severity\":\"" + severityToString(v.severity) +
           "\",\"message\":\"" + escaped + "\"}";
}

// Serialize a vector of Violations to a JSON array string.
static std::string violationsToJson(const std::vector<Violation>& vs) {
    if (vs.empty()) return "null";
    std::string result = "[";
    for (size_t i = 0; i < vs.size(); ++i) {
        if (i > 0) result += ",";
        result += violationToJson(vs[i]);
    }
    result += "]";
    return result;
}

// Validate that the first `count` args are present and are strings.
// With NAPI_DISABLE_CPP_EXCEPTIONS, calling As<String>().Utf8Value() on a
// non-string would be undefined behavior, so guard before reading args.
static bool argsAreStrings(const Napi::CallbackInfo& info, size_t count) {
    if (info.Length() < count) return false;
    for (size_t i = 0; i < count; ++i) {
        if (!info[i].IsString()) return false;
    }
    return true;
}

// ── Variable-indirection tracking ─────────────────────────
// `X=$HOME/.pi; rm -rf "$X"` hides a protected path behind a user-defined
// variable that expandVars never sees. Track literal NAME=value assignments
// across pipeline segments and substitute recorded variables ($NAME and
// ${NAME}) into later segments before the rules run.

// Expand recorded user variables in a text fragment.
static std::string applyUserVars(const std::string& text,
                                  const std::map<std::string, std::string>& vars) {
    if (vars.empty()) return text;
    std::string out;
    out.reserve(text.size());
    for (size_t i = 0; i < text.size(); ++i) {
        // Only '$' starts a substitution; everything else passes through.
        if (text[i] != '$' || i + 1 >= text.size()) {
            out += text[i];
            continue;
        }
        // ${NAME} form.
        if (text[i + 1] == '{') {
            auto close = text.find('}', i + 2);
            if (close == std::string::npos) {
                out += text[i];
                continue;
            }
            std::string name = text.substr(i + 2, close - i - 2);
            auto it = vars.find(name);
            if (it == vars.end()) {
                out += text[i];
                continue;
            }
            out += it->second;
            i = close;
            continue;
        }
        // $NAME form (word chars).
        size_t end = i + 1;
        while (end < text.size() &&
               (std::isalnum(static_cast<unsigned char>(text[end])) ||
                text[end] == '_')) {
            ++end;
        }
        std::string name = text.substr(i + 1, end - i - 1);
        auto it = end > i + 1 ? vars.find(name) : vars.end();
        if (it == vars.end()) {
            out += text[i];
            continue;
        }
        out += it->second;
        i = end - 1;
    }
    return out;
}

// Record leading NAME=value literal assignments from a segment. Values are
// dequoted and expanded (expandVars) so `X="$HOME/.pi"` records a real path.
static void collectAssignments(const std::string& segment,
                                std::map<std::string, std::string>& vars,
                                const std::string& homeDir,
                                const std::string& cwd) {
    std::vector<std::string> tokens;
    for (const auto& token : shellTokens(segment)) {
        if (token.op) break;
        tokens.push_back(token.text);
    }
    for (const auto& tok : tokens) {
        size_t eq = tok.find('=');
        if (eq == std::string::npos || eq == 0) return; // stop at first non-assignment
        char c0 = tok[0];
        if (!(c0 == '_' || std::isalpha(static_cast<unsigned char>(c0)))) return;
        bool nameOk = true;
        for (size_t j = 0; j < eq; ++j) {
            char c = tok[j];
            if (!(c == '_' || c == '-' ||
                  std::isalnum(static_cast<unsigned char>(c)))) { nameOk = false; break; }
        }
        if (!nameOk) return;
        // Dash in a name is not a valid shell var name; bail.
        if (tok.substr(0, eq).find('-') != std::string::npos) return;
        std::string name = tok.substr(0, eq);
        std::string value = dequote(tok.substr(eq + 1));
        value = expandVars(value, homeDir, cwd);
        value = resolveTilde(value, homeDir);
        vars[name] = value;
    }
}

// Keep possible working directories across conditional/pipeline branches. This
// is conservative: a failed cd must not hide a later write in the original cwd.
static std::vector<Violation> analyzeCommand(const std::string& command,
        const std::string& home, const std::string& cwd, const std::string& sessionCwd,
        unsigned depth = 0, std::map<std::string, std::string> vars = {}) {
    std::vector<Violation> all;
    if (depth > 8) return {{"shell-analysis", Severity::WARNING,
        "Command substitution nesting exceeds analysis limit; review manually"}};
    auto append = [&](const std::vector<Violation>& vs) { all.insert(all.end(), vs.begin(), vs.end()); };
    std::set<std::string> cwds{cwd};
    for (const auto& segment : splitPipeline(command)) {
        const auto expanded = applyUserVars(segment, vars);
        collectAssignments(expanded, vars, home, cwd);
        const auto words = commandWords(expanded);
        const auto name = words.empty() ? "" : std::filesystem::path(words[0]).filename().string();
        if (name == "git") append({{"git", Severity::WARNING,
            "Git command requires approval: " + expanded}});
        append(checkShellComposition(expanded));
        append(checkProcessControl(expanded));
        append(checkFileDestruction(expanded));
        append(checkPackageManager(expanded));
        for (const auto& dir : cwds) {
            append(checkSensitivePaths(expanded, home, dir));
            append(checkSelfDisablingCommand(expanded, home, dir, sessionCwd));
            for (const auto& body : extractCommandSubstitutions(expanded))
                append(analyzeCommand(body, home, dir, sessionCwd, depth + 1, vars));
        }
        if (name == "cd") {
            size_t arg = 1;
            while (arg < words.size() && (words[arg] == "--" || words[arg] == "-L" || words[arg] == "-P")) ++arg;
            const auto target = arg < words.size() ? words[arg] : home;
            auto next = cwds;
            for (const auto& dir : cwds) {
                auto dest = resolveTilde(expandVars(target, home, dir), home);
                if (dest == "-" || dest.find_first_of("$`*?") != std::string::npos) {
                    append({{"shell-analysis", Severity::WARNING,
                        "Cannot resolve cd target statically; review the compound command"}});
                    continue;
                }
                auto resolved = std::filesystem::path(dest);
                if (resolved.is_relative()) resolved = std::filesystem::path(dir) / resolved;
                std::error_code ec;
                auto canonical = std::filesystem::weakly_canonical(resolved, ec);
                next.insert((ec ? resolved.lexically_normal() : canonical).string());
            }
            if (next.size() > 32) {
                append({{"shell-analysis", Severity::WARNING,
                    "Too many possible working directories; review the compound command"}});
            } else cwds = std::move(next);
        }
    }
    std::set<std::string> seen;
    std::vector<Violation> unique;
    for (const auto& v : all)
        if (seen.insert(v.category + ":" + v.message).second) unique.push_back(v);
    return unique;
}

} // anonymous namespace

/*
 * init(extensionRoot, piConfigDir, piInstallDir, tirithBinary)
 *
 * Called once at extension startup to cache protected paths.
 */
Napi::Value InitAddon(const Napi::CallbackInfo& info) {
    if (!argsAreStrings(info, 4)) return info.Env().Undefined();
    std::string extensionRoot = info[0].As<Napi::String>().Utf8Value();
    std::string piConfigDir   = info[1].As<Napi::String>().Utf8Value();
    std::string piInstallDir  = info[2].As<Napi::String>().Utf8Value();
    std::string tirithBinary  = info[3].As<Napi::String>().Utf8Value();
    initSelfDisabling(extensionRoot, piConfigDir, piInstallDir, tirithBinary);
    return info.Env().Undefined();
}

/*
 * checkPath(cwd, targetPath, operation, homeDir) -> string
 *
 * operation: "read" | "write" | "edit"
 * Checks: cwd-escape (Warning) + self-disabling (Warning).
 */
Napi::String CheckPath(const Napi::CallbackInfo& info) {
    Napi::Env env = info.Env();
    if (!argsAreStrings(info, 4)) return Napi::String::New(env, "null");

    std::string cwd        = info[0].As<Napi::String>().Utf8Value();
    std::string targetPath = info[1].As<Napi::String>().Utf8Value();
    std::string operation  = info[2].As<Napi::String>().Utf8Value();
    std::string homeDir    = info[3].As<Napi::String>().Utf8Value();

    std::vector<Violation> all;

    // ── Cwd-escape check ──────────────────────────────────────
    // Expand ~ and shell variables ($HOME, $PWD) before resolving, so that
    // paths like "~/foo" or "$HOME/foo" are not treated as relative to cwd.
    // Bare absolute paths (starting with /) are skipped — they are explicit
    // and caught by sensitive-path / self-disabling rules instead.
    {
        std::filesystem::path rawTarget(targetPath);
        bool wasAbsolute = rawTarget.is_absolute();

        // Expand variables and tilde before canonicalization.
        std::string expanded = expandVars(targetPath, homeDir, cwd);
        expanded = resolveTilde(expanded, homeDir);

        // Skip bare absolute paths (existing design: caught by other rules).
        // But if expansion turned a non-absolute path into an absolute one
        // (e.g. "~/foo" → "/home/user/foo"), we still check it.
        if (wasAbsolute) {
            // Already absolute — skip cwd-escape check.
        } else {
            // weakly_canonical can throw on permission-denied paths.
            std::filesystem::path cwdPath;
            try {
                cwdPath = std::filesystem::weakly_canonical(cwd);
            } catch (const std::filesystem::filesystem_error&) {
                cwdPath = std::filesystem::path(cwd);
            }
            std::filesystem::path expandedPath(expanded);

            std::filesystem::path target;
            try {
                if (expandedPath.is_absolute()) {
                    // Expansion produced an absolute path (e.g. ~/foo → /home/user/foo).
                    // Resolve it directly.
                    target = std::filesystem::weakly_canonical(expanded);
                } else {
                    // Still relative — resolve against cwd.
                    target = std::filesystem::weakly_canonical(
                        std::filesystem::path(cwd) / expanded
                    );
                }
            } catch (const std::filesystem::filesystem_error&) {
                target = expandedPath.is_absolute()
                    ? std::filesystem::path(expanded)
                    : std::filesystem::path(cwd) / expanded;
            }

            std::string targetStr = target.string();
            std::string cwdStr    = cwdPath.string();
            if (cwdStr.back() != '/') cwdStr += '/';

            if (targetStr != cwdPath.string() && targetStr.rfind(cwdStr, 0) != 0) {
                all.push_back({"path-escape", Severity::WARNING,
                    "Path escape detected: '" + targetStr + "' is outside cwd '" + cwdPath.string() + "'"
                });
            }
        }
    }

    // ── Self-disabling check ──────────────────────────────────
    {
        auto selfViolations = checkSelfDisablingPath(targetPath, operation, homeDir, cwd);
        all.insert(all.end(), selfViolations.begin(), selfViolations.end());
    }

    // ── Sensitive-path check ──────────────────────────────────
    // Catches writes to sensitive files (shell init, SSH keys, etc.)
    // even when no bash command is involved (write/edit tool calls).
    {
        auto sensitiveViolations = checkSensitivePath(targetPath, operation, homeDir, cwd);
        all.insert(all.end(), sensitiveViolations.begin(), sensitiveViolations.end());
    }

    return Napi::String::New(env, violationsToJson(all));
}

/*
 * checkCommand(command, homeDir, cwd) -> string
 *
 * Runs the command through all bash rule checks:
 *   shell-composition, process-control, file-destruction,
 *   package-manager, sensitive-paths, self-disabling.
 */
Napi::String CheckCommand(const Napi::CallbackInfo& info) {
    Napi::Env env = info.Env();
    if (!argsAreStrings(info, 3)) return Napi::String::New(env, "null");

    std::string command = info[0].As<Napi::String>().Utf8Value();
    std::string homeDir = info[1].As<Napi::String>().Utf8Value();
    std::string cwd     = info[2].As<Napi::String>().Utf8Value();

    return Napi::String::New(env, violationsToJson(analyzeCommand(command, homeDir, cwd, cwd)));
}

/*
 * checkShellInitContent(targetPath, newContent, homeDir, cwd) -> string
 *
 * Checks if writing newContent to a shell init file would remove
 * guardrail initialization lines.
 */
Napi::String CheckShellInitContent(const Napi::CallbackInfo& info) {
    Napi::Env env = info.Env();
    if (!argsAreStrings(info, 4)) return Napi::String::New(env, "null");

    std::string targetPath = info[0].As<Napi::String>().Utf8Value();
    std::string newContent = info[1].As<Napi::String>().Utf8Value();
    std::string homeDir    = info[2].As<Napi::String>().Utf8Value();
    std::string cwd        = info[3].As<Napi::String>().Utf8Value();

    auto violations = checkShellInitContent(targetPath, newContent, homeDir, cwd);
    return Napi::String::New(env, violationsToJson(violations));
}

Napi::Object Init(Napi::Env env, Napi::Object exports) {
    exports.Set("init",                  Napi::Function::New(env, InitAddon));
    exports.Set("checkPath",             Napi::Function::New(env, CheckPath));
    exports.Set("checkCommand",          Napi::Function::New(env, CheckCommand));
    exports.Set("checkShellInitContent", Napi::Function::New(env, CheckShellInitContent));
    return exports;
}

NODE_API_MODULE(addon, Init)
