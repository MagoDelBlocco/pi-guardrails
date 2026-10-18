import { describe, it, beforeEach, afterEach } from "node:test";
import assert from "node:assert/strict";
import { createRequire } from "node:module";
import * as fs from "node:fs";
import * as path from "node:path";

const native = createRequire(import.meta.url)("../native/build/Release/addon");
let root, home, cwd, extension;
beforeEach(() => {
	root = fs.mkdtempSync("/tmp/guardrails-security-");
	home = path.join(root, "home with spaces");
	cwd = path.join(root, "workspace");
	extension = path.join(home, ".pi/agent/extensions/guardrails");
	for (const dir of [cwd, extension, home + "/.ssh", home + "/dotfiles", root + "/bin"])
		fs.mkdirSync(dir, { recursive: true });
	native.init(extension, home + "/.pi/agent", root + "/bin", root + "/tirith");
});
afterEach(() => fs.rmSync(root, { recursive: true, force: true }));
const check = (cmd, dir = cwd) => JSON.parse(native.checkCommand(cmd, home, dir)) ?? [];
const has = (vs, category, severity = "warning") =>
	assert.ok(vs.some(v => v.category === category && v.severity === severity), JSON.stringify(vs));
const absent = (vs, category) => assert.ok(!vs.some(v => v.category === category), JSON.stringify(vs));

describe("git approval", () => {
	for (const cmd of [
		"git", "git status", "git diff", "git commit -m change", "git push", "git reset --hard",
		"'git' status", "g\"it\" status", "/usr/bin/git status", "git -C /tmp status",
		"GIT_DIR=/tmp/repo git status", "env GIT_DIR=/tmp/repo git status",
		"sudo -u somebody git status", "command -- git status", "echo ok; git status",
		"sudo --user somebody git status", "timeout 5 git status", "nice -n 5 git status",
		"timeout --signal TERM 5 /usr/bin/git diff", "stdbuf -o L git log",
		"echo ok\ngit status", "echo ok && git status", "false || git status",
		"echo ok | git status", "echo ok & git status", "(git status)",
		"if git status; then echo ok; fi", "if true; then git status; fi",
		'echo "$(git status)"', 'echo "`git status`"', 'echo "$(echo "$(git status)")"',
		"G=git; $G status", "cat <<'EOF'\nexample\nEOF\ngit status",
		"cat <<EOF\n$(git status)\nEOF", "cat <<EOF\n'$(git status)'\nEOF",
	]) it(`requires approval: ${JSON.stringify(cmd)}`, () => has(check(cmd), "git"));
	for (const cmd of [
		'echo "git status"', "printf '%s' git", "echo git status", "which git", "command -v git",
		"gitk", "echo .git/config", "# git status", "echo ok # ; git status",
		"cat <<'EOF'\ngit status\nEOF", "echo '$(git status)'", 'echo "\\$(git status)"',
		"cat <<'EOF'\n$(git status)\nEOF", "cat <<EOF\ngit status\nEOF",
	]) it(`ignores data: ${JSON.stringify(cmd)}`, () => absent(check(cmd), "git"));
});

describe("shell parsing regressions", () => {
	for (const cmd of [
		"'bash' -c true", "bash '-c' true", "b'a'sh -c true", "bash --noprofile -c true",
		"bash -c 'echo probe'", 'echo "$(bash -c true)"', 'echo "`bash -c true`"',
		"sudo -u user bash -c true", 'echo "$(echo ok; bash -c true)"',
		"timeout 5 bash -c true", "bash -o posix -c true",
		"cat <<EOF\n$(bash -c true)\nEOF",
		"'python3' '-c' 'print(1)'", "node --trace-warnings -e 'console.log(1)'",
	]) it(`blocks nested execution: ${JSON.stringify(cmd)}`, () => has(check(cmd), "shell-composition", "critical"));
	for (const cmd of [
		'echo "bash -c true"', "echo '$(bash -c true)'", "echo ok # ; bash -c true",
		"cat <<'EOF'\nbash -c true\nEOF", "node script.js --eval", "bash script.sh -c",
	]) it(`ignores interpreter examples: ${JSON.stringify(cmd)}`, () => absent(check(cmd), "shell-composition"));
	for (const op of [">", ">>", "1>", "2>>", "&>", "&>>", ">|", ">&"]) {
		it(`checks ${op} against sensitive and protected paths`, () => {
			has(check(`echo x ${op} "$HOME/.ssh/config"`), "sensitive-path");
			has(check(`echo x ${op} "$HOME/.pi/agent/settings.json"`), "self-disabling");
		});
	}
	it("checks every tee operand and --", () => {
		for (const args of ['-a /dev/null "$HOME/.ssh/config"', '-- "$HOME/.ssh/config"'])
			has(check(`echo x | tee ${args}`), "sensitive-path");
		has(check('echo x | tee /dev/null "$HOME/.pi/agent/settings.json"'), "self-disabling");
	});
	it("does not treat fd duplication or quoted operators as file writes", () => {
		assert.deepEqual(check('echo "> ~/.ssh/config" 2>&1'), []);
	});
	it("splits newline commands and preserves clobber redirects", () => {
		has(check("echo ok\ntee ~/.ssh/config"), "sensitive-path");
		has(check("echo ok >| ~/.ssh/config"), "sensitive-path");
	});
	it("tracks cd and PWD in subsequent commands", () => {
		has(check('cd "$HOME/.ssh" && echo x > config'), "sensitive-path");
		has(check('cd "$HOME/.ssh"; echo x > "$PWD/config"'), "sensitive-path");
		has(check('cd "$HOME/.pi/agent" && tee settings.json'), "self-disabling");
	});
	it("cd cannot grant the extension-authoring exemption", () => {
		has(check(`cd "${extension}" && rm index.ts`), "self-disabling");
	});
	it("retains the original cwd when cd fails", () => {
		has(check('cd /missing || echo x > config', home + "/.ssh"), "sensitive-path");
	});
});

describe("sensitive symlinks and cwd", () => {
	it("protects both shell-init symlinks and their targets", () => {
		const target = home + "/dotfiles/bashrc";
		fs.writeFileSync(target, "config");
		fs.symlinkSync(target, home + "/.bashrc");
		for (const p of [target, home + "/.bashrc"])
			has(JSON.parse(native.checkPath(cwd, p, "edit", home)), "sensitive-path");
		has(check("echo x > ~/.bashrc"), "sensitive-path");
	});
	it("protects canonical targets of sensitive directory symlinks", () => {
		fs.mkdirSync(home + "/.config");
		fs.symlinkSync(home + "/dotfiles", home + "/.config/gcloud");
		has(JSON.parse(native.checkPath(cwd, home + "/dotfiles/credentials.json", "write", home)), "sensitive-path");
	});
	it("resolves relative protected paths against the supplied cwd", () => {
		const dir = home + "/.pi/agent";
		has(JSON.parse(native.checkPath(dir, "settings.json", "write", home)), "self-disabling");
	});
});

describe("package option placement", () => {
	for (const cmd of ["npm -g install example", "npm --global install example", "npm --prefix /tmp -g install example", "pnpm -g add example"])
		it(cmd, () => has(check(cmd), "package-manager", "critical"));
	for (const cmd of ["npx --yes example", "npx @example/package", "pnpx --yes @example/package", "yarn dlx @example/package", "python3 -m pip install example", "timeout 5 npm install example"])
		it(cmd, () => has(check(cmd), "package-manager"));
	for (const cmd of ['echo "npm -g install example"', "npm run install", "npx --help"])
		it(cmd, () => absent(check(cmd), "package-manager"));
});
