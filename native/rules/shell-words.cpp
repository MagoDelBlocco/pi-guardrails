#include "rule.h"
#include <algorithm>
#include <cctype>

namespace {
// Return the position just after a substitution. Its contents form a separate
// shell command, not words/operators of the surrounding command.
size_t substitutionEnd(const std::string& s, size_t start, unsigned nesting = 0) {
    if (nesting > 64) return s.size();
    if (s[start] == '`') {
        for (size_t i = start + 1; i < s.size(); ++i) {
            if (s[i] == '\\') ++i;
            else if (s[i] == '`') return i + 1;
        }
        return s.size();
    }
    int depth = 1;
    char quote = 0;
    for (size_t i = start + 2; i < s.size(); ++i) {
        char c = s[i];
        if (c == '\\' && quote != '\'') { ++i; continue; }
        if (quote != '\'' && (c == '`' || (c == '$' && i + 1 < s.size() && s[i + 1] == '('))) {
            i = substitutionEnd(s, i, nesting + 1) - 1;
            continue;
        }
        if (c == quote) { quote = 0; continue; }
        if (!quote && (c == '\'' || c == '"')) { quote = c; continue; }
        if (!quote && c == '(') ++depth;
        if (!quote && c == ')' && --depth == 0) return i + 1;
    }
    return s.size();
}

bool assignment(const std::string& word) {
    auto eq = word.find('=');
    if (eq == 0 || eq == std::string::npos) return false;
    if (!std::isalpha(static_cast<unsigned char>(word[0])) && word[0] != '_') return false;
    return std::all_of(word.begin(), word.begin() + eq, [](unsigned char c) {
        return std::isalnum(c) || c == '_';
    });
}
} // namespace

std::vector<ShellToken> shellTokens(const std::string& s) {
    std::vector<ShellToken> out;
    struct Heredoc { std::string delimiter; bool stripTabs; bool expand; };
    std::vector<Heredoc> heredocs;
    std::string word;
    size_t start = 0;
    char quote = 0;
    bool active = false, delimiter = false, stripTabs = false;
    auto flush = [&](size_t end) {
        if (!active) return;
        out.push_back({word, false, start, end});
        if (delimiter) {
            const auto spelling = s.substr(start, end - start);
            heredocs.push_back({word, stripTabs, spelling.find_first_of("'\"\\") == std::string::npos});
            delimiter = false;
        }
        word.clear(); active = false;
    };
    for (size_t i = 0; i < s.size();) {
        char c = s[i];
        if (!quote && !active && c == '#') {
            while (i < s.size() && s[i] != '\n') ++i;
            continue;
        }
        if (!quote && std::isspace(static_cast<unsigned char>(c))) {
            flush(i);
            if (c == '\n') {
                size_t begin = i++;
                // Heredoc payload is data. Do not interpret its lines as commands.
                for (const auto& doc : heredocs) {
                    const size_t bodyStart = i;
                    size_t bodyEnd = i;
                    while (i < s.size()) {
                        auto end = s.find('\n', i);
                        if (end == std::string::npos) end = s.size();
                        std::string line = s.substr(i, end - i);
                        if (doc.stripTabs) line.erase(0, line.find_first_not_of('\t'));
                        bodyEnd = i;
                        i = end < s.size() ? end + 1 : end;
                        if (line == doc.delimiter) break;
                        bodyEnd = i;
                    }
                    if (doc.expand) out.push_back({s.substr(bodyStart, bodyEnd - bodyStart), false, bodyStart, bodyEnd, true});
                }
                heredocs.clear();
                out.push_back({"\n", true, begin, i});
            } else ++i;
            continue;
        }
        if (!quote && std::string(";&|<>()").find(c) != std::string::npos) {
            // IO-number prefixes belong to redirects, not command arguments.
            if ((c == '<' || c == '>') && active &&
                std::all_of(word.begin(), word.end(), [](unsigned char x) { return std::isdigit(x); })) {
                word.clear(); active = false;
            }
            flush(i);
            size_t begin = i++;
            std::string op(1, c);
            if (i < s.size() && ((c == s[i] && c != '(' && c != ')') ||
                ((c == '<' || c == '>') && (s[i] == '&' || s[i] == '(')) ||
                (c == '>' && s[i] == '|') || (c == '&' && s[i] == '>'))) op += s[i++];
            if (i < s.size() && ((op == "&>" && s[i] == '>') ||
                (op == "<<" && (s[i] == '-' || s[i] == '<')))) op += s[i++];
            out.push_back({op, true, begin, i});
            if (op == "<<" || op == "<<-") { delimiter = true; stripTabs = op == "<<-"; }
            continue;
        }
        if (!active) { start = i; active = true; }
        if (c == '\\' && quote != '\'' && i + 1 < s.size()) {
            char next = s[i + 1];
            if (!quote || next == '$' || next == '`' || next == '"' || next == '\\' || next == '\n') {
                if (next != '\n') word += next;
                i += 2; continue;
            }
        }
        if (c == quote) { quote = 0; ++i; continue; }
        if (!quote && (c == '\'' || c == '"')) { quote = c; ++i; continue; }
        if (quote != '\'' && (c == '`' || (c == '$' && i + 1 < s.size() && s[i + 1] == '('))) {
            size_t end = substitutionEnd(s, i);
            word += s.substr(i, end - i); i = end; continue;
        }
        word += c; ++i;
    }
    flush(s.size());
    return out;
}

std::vector<std::string> commandWords(const std::string& command) {
    std::vector<std::string> words;
    const auto tokens = shellTokens(command);
    for (size_t i = 0; i < tokens.size(); ++i) {
        const auto& t = tokens[i];
        if (t.heredoc) continue;
        if (t.op) {
            if (t.text.find_first_of("<>") != std::string::npos) { ++i; continue; }
            if ((t.text == "(" || t.text == "{") && words.empty()) continue;
            break;
        }
        words.push_back(t.text);
    }
    size_t first = 0;
    while (first < words.size()) {
        const auto name = std::filesystem::path(words[first]).filename().string();
        if (assignment(words[first]) || name == "!" || name == "{" ||
            name == "if" || name == "then" || name == "elif" || name == "else" ||
            name == "while" || name == "until" || name == "do") { ++first; continue; }
        if (name != "sudo" && name != "env" && name != "command" && name != "timeout" &&
            name != "nice" && name != "nohup" && name != "time" && name != "stdbuf") break;
        ++first;
        while (first < words.size() && words[first].size() > 1 && words[first][0] == '-') {
            const auto flag = words[first++];
            if (name == "command" && (flag == "-v" || flag == "-V")) return {};
            if (flag == "--") break;
            if ((name == "sudo" && (flag == "-u" || flag == "--user" || flag == "-g" || flag == "--group" || flag == "-h" || flag == "-p" || flag == "-C")) ||
                (name == "env" && (flag == "-u" || flag == "--unset" || flag == "-C" || flag == "--chdir")) ||
                (name == "timeout" && (flag == "-s" || flag == "--signal" || flag == "-k" || flag == "--kill-after")) ||
                (name == "nice" && (flag == "-n" || flag == "--adjustment")) ||
                (name == "time" && (flag == "-o" || flag == "--output" || flag == "-f" || flag == "--format")) ||
                (name == "stdbuf" && (flag == "-i" || flag == "-o" || flag == "-e"))) {
                if (first < words.size()) ++first;
            }
        }
        if (name == "timeout" && first < words.size()) ++first; // duration
    }
    return {words.begin() + first, words.end()};
}

std::vector<std::string> extractCommandSubstitutions(const std::string& command) {
    std::vector<std::string> bodies;
    for (const auto& token : shellTokens(command)) {
        if (token.op) continue;
        char quote = 0;
        for (size_t i = token.start; i < token.end; ++i) {
            char c = command[i];
            if (c == '\\' && quote != '\'') { ++i; continue; }
            // Quotes in an unquoted heredoc are data, not shell quoting.
            if (!token.heredoc && c == quote) { quote = 0; continue; }
            if (!token.heredoc && !quote && (c == '\'' || c == '"')) { quote = c; continue; }
            if (quote != '\'' && (c == '`' || (c == '$' && i + 1 < token.end && command[i + 1] == '('))) {
                size_t end = substitutionEnd(command, i);
                size_t prefix = c == '`' ? 1 : 2;
                if (end > i + prefix) bodies.push_back(command.substr(i + prefix, end - i - prefix - 1));
                i = end - 1;
            }
        }
    }
    return bodies;
}

std::vector<std::string> teeTargets(const std::string& command) {
    const auto words = commandWords(command);
    if (words.empty() || std::filesystem::path(words[0]).filename() != "tee") return {};
    std::vector<std::string> targets;
    bool options = true;
    for (size_t i = 1; i < words.size(); ++i) {
        if (options && words[i] == "--") { options = false; continue; }
        if (options && !words[i].empty() && words[i][0] == '-') continue;
        targets.push_back(words[i]);
    }
    return targets;
}
