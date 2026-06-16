#include <napi.h>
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
        if (c == '"')  escaped += "\\\"";
        else if (c == '\\') escaped += "\\\\";
        else if (c == '\n') escaped += "\\n";
        else if (c == '\r') escaped += "\\r";
        else if (c == '\t') escaped += "\\t";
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

    std::vector<Violation> all;

    // Split into pipeline segments so compounds like
    // `do_stuff && rm /path/to/extension/config` block on segment 2.
    auto segments = splitPipeline(command);

    for (const auto& seg : segments) {
        auto shellViolations = checkShellComposition(seg);
        all.insert(all.end(), shellViolations.begin(), shellViolations.end());

        auto processViolations = checkProcessControl(seg);
        all.insert(all.end(), processViolations.begin(), processViolations.end());

        auto destroyViolations = checkFileDestruction(seg);
        all.insert(all.end(), destroyViolations.begin(), destroyViolations.end());

        auto pkgViolations = checkPackageManager(seg);
        all.insert(all.end(), pkgViolations.begin(), pkgViolations.end());

        auto sensitiveViolations = checkSensitivePaths(seg, homeDir, cwd);
        all.insert(all.end(), sensitiveViolations.begin(), sensitiveViolations.end());

        auto selfViolations = checkSelfDisablingCommand(seg, homeDir, cwd);
        all.insert(all.end(), selfViolations.begin(), selfViolations.end());
    }

    return Napi::String::New(env, violationsToJson(all));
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
