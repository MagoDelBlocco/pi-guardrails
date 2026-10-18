#include "rule.h"
#include <regex>

std::vector<Violation> checkShellComposition(const std::string& command) {
    std::vector<Violation> violations;
    auto block = [&](const std::string& message) {
        violations.push_back({"shell-composition", Severity::CRITICAL, message});
    };
    for (const auto& token : shellTokens(command)) {
        if (token.op && (token.text == "<(" || token.text == ">(")) {
            block("Process substitution detected: embedded commands bypass guardrail analysis");
            break;
        }
    }
    const auto words = commandWords(command);
    if (words.empty()) return violations;
    const auto name = std::filesystem::path(words[0]).filename().string();
    if ((name == "eval" || name == "exec" || name == "pi") && words.size() > 1) {
        block(name + " detected: nested execution bypasses guardrail analysis");
        return violations;
    }
    std::string flags;
    if (name == "bash" || name == "sh" || name == "zsh" || name == "ksh" ||
        name == "dash" || name == "fish" || std::regex_match(name, std::regex("python[23]?(\\.[0-9]+)?"))) flags = "c";
    else if (name == "node") flags = "ep";
    else if (name == "perl" || name == "ruby") flags = "eE";
    else if (name == "php") flags = "r";
    if (flags.empty()) return violations;
    for (size_t i = 1; i < words.size(); ++i) {
        const auto& arg = words[i];
        if (arg == "--" || arg.empty() || arg[0] != '-') break;
        const bool longEval = (name == "node" &&
            (arg == "--eval" || arg.rfind("--eval=", 0) == 0 || arg == "--print" || arg.rfind("--print=", 0) == 0));
        if (longEval || (arg.size() > 1 && arg[1] != '-' && arg.find_first_of(flags, 1) != std::string::npos)) {
            block(name + " inline code detected: interpreter execution bypasses guardrail analysis");
            break;
        }
        // These interpreter options consume a separate argument before -c/-e.
        if (arg == "-W" || arg == "-X" || arg == "-o" || arg == "--rcfile" || arg == "--init-file" ||
            arg == "--require" || (name == "node" && arg == "-r")) ++i;
    }
    return violations;
}
