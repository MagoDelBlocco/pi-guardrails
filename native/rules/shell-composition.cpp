#include "rule.h"
#include <regex>
#include <cctype>

namespace {

// Mask a command segment for payload-agnostic interpreter scanning:
// 1. blankQuoted — remove quoted content, so `echo "bash -c foo"` and
//    `grep -rn "python -c" docs/` are invisible to the operator scans.
//    A real `bash -c 'rm -rf /'` still leaves the `bash -c` trigger visible.
// 2. mask comments — after blanking, a `#` at line start or after
//    whitespace begins a real comment; drop it to end of line so
//    `echo done  # node -e x` is not flagged.
std::string maskQuotedAndComments(const std::string& cmd) {
    std::string blanked = blankQuoted(cmd);
    std::string out;
    out.reserve(blanked.size());
    for (size_t i = 0; i < blanked.size(); ++i) {
        char c = blanked[i];
        if (c == '#' &&
            (i == 0 || std::isspace(static_cast<unsigned char>(blanked[i - 1])))) {
            while (i < blanked.size() && blanked[i] != '\n') ++i;
            if (i < blanked.size()) out += blanked[i]; // keep the newline
            continue;
        }
        out += c;
    }
    return out;
}

// One inline-code interpreter pattern and its violation message.
struct InterpreterRule {
    const char* pattern;
    const char* message;
};

// Inline-code execution patterns. All match against the masked command
// (quotes and comments removed) — quoted content and comments must not
// trigger CRITICAL auto-blocks.
const InterpreterRule INTERPRETER_RULES[] = {
    // bash -c, sh -c, zsh -c, ksh -c, dash -c, fish -c
    {"\\b(bash|sh|zsh|ksh|dash|fish)\\s+-[a-zA-Z]*c\\b",
     "Shell -c detected: nested shell invocation bypasses guardrail analysis"},
    // python -c (python, python2, python3)
    {"\\bpython[23]?\\s+-[a-zA-Z]*c\\b",
     "python -c detected: inline Python execution bypasses guardrail analysis"},
    // node -e
    {"\\bnode\\s+-[a-zA-Z]*e\\b",
     "node -e detected: inline Node.js execution bypasses guardrail analysis"},
    // node --eval
    {"\\bnode\\s+--eval\\b",
     "node --eval detected: inline Node.js execution bypasses guardrail analysis"},
    // perl -e, perl -E
    {"\\bperl\\s+-[a-zA-Z]*[eE]\\b",
     "perl -e/-E detected: inline Perl execution bypasses guardrail analysis"},
    // ruby -e, ruby -E
    {"\\bruby\\s+-[a-zA-Z]*[eE]\\b",
     "ruby -e/-E detected: inline Ruby execution bypasses guardrail analysis"},
    // php -r
    {"\\bphp\\s+-[a-zA-Z]*r\\b",
     "php -r detected: inline PHP execution bypasses guardrail analysis"},
    // pi CLI (base command with subcommand).
    // Anchor to command position — start of the segment or after a pipeline /
    // subshell operator, allowing leading `VAR=val` env assignments — so that
    // "pi" appearing as an argument or inside prose (e.g. `echo happy pi day`)
    // is not flagged.
    {"(^|[|&;(])\\s*(?:\\w+=\\S+\\s+)*pi\\s+\\S",
     "pi command detected: nested agent invocation bypasses guardrail analysis"},
    // eval as standalone command: beginning of string, or after ; | && || (
    // but not inside quotes or as a word substring.
    {"(^|\\s|;|\\||&|\\()\\beval\\s",
     "eval detected: evaluates arbitrary shell code bypassing guardrail analysis"},
    // exec followed by a command (not fd redirection).
    // exec 3>&1 is fd redirection (allow). exec /bin/bash is process
    // replacement (block). Heuristic: exec followed by a token that is NOT
    // a digit or contains >& or <&.
    {"(^|\\s|;|\\||&|\\()\\bexec\\s+(?!\\d)[^&<>]",
     "exec detected: process replacement bypasses guardrail analysis"},
};

} // anonymous namespace

/*
 * Shell composition (Critical): detect nested interpreters, eval, exec,
 * and process substitution — all bypass static analysis.
 */
std::vector<Violation> checkShellComposition(const std::string& command) {
    std::vector<Violation> violations;

    // All interpreter/eval/exec scans run against the masked form.
    std::string processed = maskQuotedAndComments(command);

    // ── Inline-code interpreters, eval, exec, pi CLI ─────────
    // Regexes are compiled once on first call and reused thereafter.
    static const std::vector<std::pair<std::regex, const char*>> compiled = [] {
        std::vector<std::pair<std::regex, const char*>> v;
        for (const auto& rule : INTERPRETER_RULES)
            v.emplace_back(rule.pattern, rule.message);
        return v;
    }();
    for (const auto& entry : compiled) {
        if (std::regex_search(processed, entry.first)) {
            violations.push_back({"shell-composition", Severity::CRITICAL,
                entry.second});
        }
    }

    // ── Process substitution <(...) and >(...) ─────────────────
    // These embed command sequences that bypass static analysis.
    // Check in masked form (quotes and comments removed) to avoid false
    // positives inside strings and comments.
    if (processed.find("<(") != std::string::npos ||
        processed.find(">(") != std::string::npos) {
        violations.push_back({"shell-composition", Severity::CRITICAL,
            "Process substitution <(...) or >(...) detected: embedded commands bypass guardrail analysis"});
    }

    return violations;
}
