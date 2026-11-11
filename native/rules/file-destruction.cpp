#include "rule.h"
#include <algorithm>
#include <regex>

namespace {

bool within(const std::filesystem::path& target, const std::filesystem::path& root) {
    auto t = target.begin(), r = root.begin();
    for (; r != root.end(); ++r, ++t)
        if (t == target.end() || *t != *r) return false;
    return true;
}

Severity deletionSeverity(const std::string& raw, const std::string& home,
                          const std::string& cwd, const std::string& sessionCwd) {
    // Unknown runtime expansions cannot be proven to stay in the workspace.
    // A glob confined by a literal directory prefix is safe to prompt for.
    std::string target = resolveTilde(expandVars(raw, home, cwd), home);
    if (target.empty() || target.find_first_of("$`{}[]?") != std::string::npos)
        return Severity::CRITICAL;
    const auto star = target.find('*');
    if (star != std::string::npos) {
        if (target.find("/..", star) != std::string::npos) return Severity::CRITICAL;
        const auto slash = target.rfind('/', star);
        target = slash == std::string::npos ? "." : target.substr(0, slash);
    }
    std::error_code ec;
    auto root = std::filesystem::weakly_canonical(sessionCwd, ec);
    if (ec) return Severity::CRITICAL;
    auto path = std::filesystem::path(target);
    if (path.is_relative()) {
        auto executionDir = std::filesystem::weakly_canonical(cwd, ec);
        if (ec) return Severity::CRITICAL;
        path = executionDir / path;
    }
    // Removing a symlink deletes its directory entry, so check both that
    // entry's lexical location and its resolved destination.
    if (!within(path.lexically_normal(), root)) return Severity::CRITICAL;
    auto resolved = std::filesystem::weakly_canonical(path, ec);
    if (ec) return Severity::CRITICAL;
    return within(resolved, root) ? Severity::WARNING : Severity::CRITICAL;
}

void addDeletion(std::vector<Violation>& out, const std::string& command,
                 const std::string& target, const std::string& home,
                 const std::string& cwd, const std::string& sessionCwd) {
    const auto severity = deletionSeverity(target, home, cwd, sessionCwd);
    out.push_back({"file-destruction", severity,
        command + " deletes '" + target + "'" +
        (severity == Severity::CRITICAL ? " outside the current directory or at an unresolved path" : "")});
}

} // namespace

std::vector<Violation> checkFileDestruction(const std::string& command,
                                             const std::string& home,
                                             const std::string& cwd,
                                             const std::string& sessionCwd) {
    std::vector<Violation> violations;
    const auto words = commandWords(command);
    if (words.empty()) return violations;
    const auto name = std::filesystem::path(words[0]).filename().string();

    if (name == "rm" || name == "rmdir" || name == "unlink" ||
        name == "trash" || name == "trash-put" || name == "gio") {
        size_t first = name == "gio" && words.size() > 1 && words[1] == "trash" ? 2 : 1;
        if (name == "gio" && first != 2) return violations;
        bool operands = false;
        for (size_t i = first; i < words.size(); ++i) {
            const auto& word = words[i];
            if (!operands && word == "--") { operands = true; continue; }
            if (!operands && !word.empty() && word[0] == '-') continue;
            addDeletion(violations, name, word, home, cwd, sessionCwd);
        }
    } else if (name == "git") {
        std::string gitCwd = cwd;
        size_t i = 1;
        for (; i < words.size(); ++i) {
            if (words[i] == "-C" && i + 1 < words.size()) {
                gitCwd = (std::filesystem::path(gitCwd) / words[++i]).string();
            } else if (words[i].rfind("-C", 0) == 0 && words[i].size() > 2) {
                gitCwd = (std::filesystem::path(gitCwd) / words[i].substr(2)).string();
            } else if (!words[i].empty() && words[i][0] == '-') {
                continue;
            } else break;
        }
        if (i < words.size() && (words[i] == "rm" || words[i] == "clean")) {
            const auto action = words[i++];
            bool any = false, operands = false;
            for (; i < words.size(); ++i) {
                if (!operands && words[i] == "--") { operands = true; continue; }
                if (!operands && !words[i].empty() && words[i][0] == '-') continue;
                addDeletion(violations, "git " + action,
                    (std::filesystem::path(gitCwd) / words[i]).string(), home, cwd, sessionCwd);
                any = true;
            }
            if (!any && action == "clean")
                addDeletion(violations, "git clean", gitCwd, home, cwd, sessionCwd);
        }
    } else if (name == "rsync" && words.size() > 2) {
        bool deletes = false;
        for (const auto& word : words)
            if (word == "--del" || word.rfind("--delete", 0) == 0) deletes = true;
        if (deletes) {
            const auto& destination = words.back();
            if (destination.find(':') != std::string::npos)
                violations.push_back({"file-destruction", Severity::CRITICAL,
                    "rsync deletion destination cannot be verified as inside the current directory"});
            else addDeletion(violations, "rsync --delete", destination, home, cwd, sessionCwd);
        }
    } else if (name == "find" &&
               std::find(words.begin() + 1, words.end(), "-delete") != words.end()) {
        if (std::find(words.begin() + 1, words.end(), "-L") != words.end())
            violations.push_back({"file-destruction", Severity::CRITICAL,
                "find -L -delete may follow symlinks outside the current directory"});
        bool foundRoot = false;
        for (size_t i = 1; i < words.size(); ++i) {
            const auto& word = words[i];
            if (word == "-H" || word == "-L" || word == "-P") continue;
            if (word.empty() || word[0] == '-' || word == "!" || word == "(" || word == ")") break;
            addDeletion(violations, "find -delete", word, home, cwd, sessionCwd);
            foundRoot = true;
        }
        if (!foundRoot) addDeletion(violations, "find -delete", ".", home, cwd, sessionCwd);
    } else if (name == "xargs" || name == "find") {
        // A deletion program fed by xargs/find -exec has targets determined at runtime.
        bool executesDeletion = false;
        for (size_t i = 1; i < words.size(); ++i)
            if (words[i] == "rm" || words[i] == "rmdir" || words[i] == "unlink")
                executesDeletion = true;
        if (executesDeletion)
            violations.push_back({"file-destruction", Severity::CRITICAL,
                "Deletion targets are computed at runtime and cannot be verified inside the current directory"});
    }

    // These overwrite file contents rather than unlinking names, but remain gated.
    const auto processed = blankQuoted(command);
    static const std::regex dd_re("\\bdd\\b.*\\bof=");
    if (std::regex_search(processed, dd_re))
        violations.push_back({"file-destruction", Severity::WARNING,
            "dd detected: low-level block copy can overwrite disks or files"});
    static const std::regex shred_re("\\bshred\\b(\\s+-[a-zA-Z]+)*\\s+[^-]\\S*");
    if (std::regex_search(processed, shred_re))
        violations.push_back({"file-destruction", Severity::WARNING,
            "shred detected: securely overwrites files, making recovery impossible"});
    return violations;
}
