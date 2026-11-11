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
		"git", "git --version", "git status --short", "git diff --stat", "git diff --cached",
		"git log --oneline -5", "git show HEAD", "git shortlog", "git blame file", "git grep needle",
		"git ls-files", "git ls-tree HEAD", "git ls-remote origin", "git rev-parse HEAD", "git rev-list HEAD",
		"git show-ref", "git for-each-ref", "git merge-base HEAD main", "git cat-file -p HEAD",
		"git describe --tags", "git branch", "git branch -avv", "git branch --show-current",
		"git branch --list 'feature/*'", "git branch --contains HEAD", "git tag", "git tag -l 'v*'",
		"git config --get user.name", "git config --global --list", "git config user.name",
		"git config get user.name", "git config list", "git remote -v", "git remote get-url origin",
		"git stash list", "git stash show", "git worktree list --porcelain", "git reflog show",
		"git -C /tmp --no-pager diff", "git --git-dir=/tmp/repo --work-tree /tmp status",
		"'git' status", "sudo git status", "echo ok && git diff", 'echo "$(git rev-parse HEAD)"',
	]) it(`allows inspection: ${JSON.stringify(cmd)}`, () => absent(check(cmd), "git"));
	for (const cmd of [
		"git branch new", "git branch -D old", "git branch --list -d old", "git branch -m old new",
		"git tag v1", "git tag --list -d v1", "git config user.name changed", "git config set user.name changed",
		"git config --global --unset user.name", "git remote add origin url", "git stash", "git stash pop",
		"git worktree prune", "git reflog expire --all", "git fetch", "git pull", "git checkout main",
		"git diff --output=/tmp/result", "git log --output /tmp/result", "git diff --out=/tmp/result",
		"git diff --ext-diff", "git cat-file --filters HEAD:file", "git grep -Ovim needle",
		"git ls-remote --upload-pack=/tmp/evil /repo", "git ls-remote --push origin :refs/heads/main",
		"git ls-remote --update-head-ok /repo", "git log --help", "git diff --hel=1",
		"git -c alias.inspect='!echo command' inspect", "git -c core.fsmonitor=helper status",
		"git custom-alias", "git status && git push", 'echo "$(git push)"',
	]) it(`retains approval: ${JSON.stringify(cmd)}`, () => has(check(cmd), "git"));
	for (const cmd of [
		"git add file", "git commit -m change", "git push", "git reset --hard",
		"'git' add file", "g\"it\" add file", "/usr/bin/git add file", "git -C /tmp add file",
		"GIT_DIR=/tmp/repo git add file", "env GIT_DIR=/tmp/repo git add file",
		"sudo -u somebody git add file", "command -- git add file", "echo ok; git add file",
		"sudo --user somebody git add file", "timeout 5 git add file", "nice -n 5 git add file",
		"timeout --signal TERM 5 /usr/bin/git commit -m change", "stdbuf -o L git push",
		"echo ok\ngit add file", "echo ok && git add file", "false || git add file",
		"echo ok | git add file", "echo ok & git add file", "(git add file)",
		"if git add file; then echo ok; fi", "if true; then git add file; fi",
		'echo "$(git add file)"', 'echo "`git add file`"', 'echo "$(echo "$(git add file)")"',
		"G=git; $G push", "cat <<'EOF'\nexample\nEOF\ngit add file",
		"cat <<EOF\n$(git add file)\nEOF", "cat <<EOF\n'$(git add file)'\nEOF",
	]) it(`requires approval: ${JSON.stringify(cmd)}`, () => has(check(cmd), "git"));
	for (const cmd of [
		'echo "git add file"', "printf '%s' git", "echo git add file", "which git", "command -v git",
		"gitk", "echo .git/config", "# git add file", "echo ok # ; git add file",
		"cat <<'EOF'\ngit add file\nEOF", "echo '$(git add file)'", 'echo "\\$(git add file)"',
		"cat <<'EOF'\n$(git add file)\nEOF", "cat <<EOF\ngit add file\nEOF",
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

describe("deletion boundaries", () => {
	for (const cmd of [
		"rm file", "rm -rf src", "rm -rf ./src/*", "rmdir empty", "unlink file",
		"find . -name '*.tmp' -delete", "git rm file", "git clean -fd",
		"rsync -a --delete source/ output/", "trash file", "gio trash file",
	]) it(`warns inside cwd: ${cmd}`, () => has(check(cmd), "file-destruction"));
	for (const cmd of [
		"rm ../file", "rm -rf /tmp/outside", "rm -rf ../*", "rm -rf src/*/../../..", "rmdir ..", "unlink ../file",
		"find .. -delete", "find . ../other -delete", "find -L . -delete", "git rm ../file",
		"git -C .. clean -fd", "rsync --delete source/ ../output/",
		"cd .. && rm file", 'rm "$HOME/.ssh/config"',
	]) it(`blocks outside cwd: ${cmd}`, () => has(check(cmd), "file-destruction", "critical"));
	it("checks symlink resolution and rejects runtime targets", () => {
		fs.symlinkSync(home + "/dotfiles", cwd + "/linked");
		has(check("rm linked/other"), "file-destruction", "critical");
		fs.symlinkSync(cwd + "/file", home + "/dotfiles/link");
		has(check(`rm "${home}/dotfiles/link"`), "file-destruction", "critical");
		has(check('rm "$UNKNOWN/file"'), "file-destruction", "critical");
		has(check("echo files | xargs rm"), "file-destruction", "critical");
	});
	it("does not flag inert deletion text", () => {
		absent(check("echo 'rm -rf ../file'"), "file-destruction");
		absent(check("find . -name '*.tmp'"), "file-destruction");
	});
});

describe("compound command false positives", () => {
	for (const cmd of [
		"echo rm /", 'echo "rm /"', "cat <<'EOF'\nrm /\nEOF",
		"echo /tmp/kill.log", "cat <<EOF\na & b\nEOF",
		"echo ok && echo done", "echo escaped\\&literal",
	]) it(`ignores data and chain syntax: ${JSON.stringify(cmd)}`, () => {
		absent(check(cmd), "self-disabling");
		absent(check(cmd), "process-control");
	});
	it("still gates real root deletion and background work", () => {
		has(check("rm /"), "file-destruction", "critical");
		has(check("echo ok & echo next"), "process-control");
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
