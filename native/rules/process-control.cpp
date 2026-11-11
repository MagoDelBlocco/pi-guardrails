#include "rule.h"

/*
 * Process control: detect commands that manage or background processes.
 *
 * Patterns:
 *   kill, killall, pkill  — signal/terminate other processes
 *   nohup                 — run immune to hangups
 *   disown                — remove from shell's job table
 *   trailing &            — background a process (but not && or &>)
 */

std::vector<Violation> checkProcessControl(const std::string& command) {
    std::vector<Violation> violations;

    const auto words = commandWords(command);
    const auto name = words.empty() ? "" : std::filesystem::path(words[0]).filename().string();
    const auto tokens = shellTokens(command);

    if (name == "kill" || name == "killall" || name == "pkill") {
        violations.push_back({
            "process-control",
            Severity::WARNING,
            "Process control detected: kill/killall/pkill can terminate system processes"
        });
    }

    // nohup
    bool nohup = false;
    for (const auto& token : tokens) {
        if (!token.op && !token.heredoc && token.text == "nohup") nohup = true;
        if (!words.empty() && !token.op && !token.heredoc && token.text == words.front()) break;
    }
    if (nohup) {
        violations.push_back({
            "process-control",
            Severity::WARNING,
            "nohup detected: process will survive session termination"
        });
    }

    // disown
    if (name == "disown") {
        violations.push_back({
            "process-control",
            Severity::WARNING,
            "disown detected: process removed from shell job table"
        });
    }

    // Only a parsed shell operator is a background launch. Heredoc bodies,
    // quoted examples, and escaped ampersands are data.
    for (const auto& token : tokens) {
        if (token.op && token.text == "&") {
            violations.push_back({
                "process-control",
                Severity::WARNING,
                "Background process (&) detected: process will run independently of the shell"
            });
            break;
        }
    }

    return violations;
}
