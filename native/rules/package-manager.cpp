#include "rule.h"
#include <algorithm>
#include <set>

std::vector<Violation> checkPackageManager(const std::string& command) {
    auto words = commandWords(command);
    if (words.empty()) return {};
    // Preserve coverage of Python's standard pip entry point.
    const auto executable = std::filesystem::path(words[0]).filename().string();
    if (executable == "python" || executable == "python2" || executable == "python3") {
        for (size_t i = 1; i + 1 < words.size() && words[i].rfind("-", 0) == 0; ++i) {
            if (words[i] == "-m" && (words[i + 1] == "pip" || words[i + 1] == "pip3")) {
                words.erase(words.begin(), words.begin() + i + 1);
                break;
            }
        }
    }
    const auto name = std::filesystem::path(words[0]).filename().string();
    const auto has = [&](const std::string& flag) {
        return std::find(words.begin() + 1, words.end(), flag) != words.end();
    };
    const bool global = has("-g") || has("--global") || has("--global=true");
    static const std::set<std::string> valueOptions = {
        "--prefix", "--cache", "--registry", "--cwd", "--dir", "-C", "--directory",
        "--config", "--config-file", "--index-url", "--extra-index-url", "--python"
    };
    size_t sub = 1;
    while (sub < words.size() && !words[sub].empty() && words[sub][0] == '-') {
        const auto option = words[sub++];
        if (option == "--") break;
        if (valueOptions.count(option) && sub < words.size()) ++sub;
    }
    const std::string verb = sub < words.size() ? words[sub] : "";
    const std::string next = sub + 1 < words.size() ? words[sub + 1] : "";
    bool install = false, critical = false;
    if (name == "npm" || name == "pnpm" || name == "bun") {
        install = verb == "install" || verb == "i" || verb == "ci" || verb == "add";
        critical = global;
        if ((name == "bun" && verb == "x") || (name == "pnpm" && verb == "dlx")) install = true;
    } else if (name == "yarn") {
        install = verb == "install" || verb == "add" || verb == "dlx" || (verb == "global" && next == "add");
        critical = verb == "global";
    } else if (name == "pip" || name == "pip3") {
        install = verb == "install";
        critical = has("--user");
    } else if (name == "pipx") {
        install = verb == "install" || verb == "run";
    } else if (name == "uv") {
        install = verb == "add" || (verb == "pip" && next == "install");
    } else if (name == "cargo" || name == "gem" || name == "go") {
        install = verb == "install";
    } else if (name == "composer") {
        install = verb == "install" || verb == "require";
    } else if (name == "npx" || name == "pnpx" || name == "bunx") {
        install = words.size() > 1 && !(words.size() == 2 &&
            (has("--help") || has("--version") || has("-h") || has("-v")));
    }
    if (!install) return {};
    return {{"package-manager", critical ? Severity::CRITICAL : Severity::WARNING,
        name + (critical ? " global/user install" : " install or execution") +
        " detected: packages can execute arbitrary code"}};
}
