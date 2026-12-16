/**
 * TypeScript-layer tests for index.ts (the extension entry point).
 *
 * These drive the real `tool_call` hook through a fake `pi` / `ctx` so the
 * session-scoped read-before-write tracking is exercised end to end.
 *
 * Run with: node --test tests/index.test.js
 */

import { EventEmitter } from "node:events";
import { describe, it, beforeEach } from "node:test";
import assert from "node:assert/strict";
import { createRequire } from "node:module";
import * as path from "node:path";
import * as fs from "node:fs";
import * as os from "node:os";
import { mkdtempSync, writeFileSync } from "node:fs";
import * as childProcess from "node:child_process";

const require = createRequire(import.meta.url);

// Load the TypeScript extension through pi's TS loader (jiti).
const jiti = require("jiti")(import.meta.url, { interopDefault: true });
const extensionFactory = jiti("../index.ts");

// ── Fake pi / ctx harness ────────────────────────────────────────

function makeHarness(cwd, ui = {}) {
	const handlers = {};
	const pi = {
		events: new EventEmitter(),
		on(event, handler) {
			handlers[event] = handler;
		},
	};
	const factory =
		typeof extensionFactory === "function"
			? extensionFactory
			: extensionFactory.default;
	factory(pi);

	const identity = (s) => s;
	const ctx = {
		hasUI: false, // headless: warnings auto-deny via askConfirm fallback
		cwd,
		ui: {
			setStatus() {},
			theme: { bg: (_k, s) => s ?? "", fg: (_k, s) => s ?? "", bold: identity },
			custom: async () => undefined,
			confirm: async () => false,
		},
	};
	Object.assign(ctx, ui);

	return {
		events: pi.events,
		async session() {
			await handlers.session_start({}, ctx);
		},
		async tool(toolName, input) {
			return handlers.tool_call({ toolName, input }, ctx);
		},
		async result(toolName, input, isError = false) {
			await handlers.tool_result({ toolName, input, isError }, ctx);
		},
		ctx,
	};
}

// ── Tests ────────────────────────────────────────────────────────

describe("read-before-write (index.ts)", () => {
	let tmpDir, h;

	beforeEach(async () => {
		tmpDir = mkdtempSync(path.join(os.tmpdir(), "guardrails-ts-"));
		h = makeHarness(tmpDir);
		await h.session();
	});

	it("allows writing a brand-new file", async () => {
		const result = await h.tool("write", {
			path: path.join(tmpDir, "new.txt"),
			content: "hello",
		});
		assert.equal(result, undefined, "new file write should not be blocked");
	});

	it("allows editing a file we just wrote this session", async () => {
		const p = path.join(tmpDir, "created.txt");
		// The write tool call happens while the file does not yet exist...
		const w = await h.tool("write", { path: p, content: "v1" });
		assert.equal(w, undefined, "write of a new file should be allowed");
		writeFileSync(p, "v1"); // ...then pi executes the write, so it now exists.
		await h.result("write", { path: p });
		// A follow-up edit must NOT be treated as a blind edit, because the
		// write recorded the path this session.
		const e = await h.tool("edit", { path: p });
		assert.equal(e, undefined, "edit after write should be allowed");
	});

	it("blocks editing an existing file that was never read or written", async () => {
		const p = path.join(tmpDir, "preexisting.txt");
		writeFileSync(p, "untouched");
		const result = await h.tool("edit", { path: p });
		assert.ok(result && result.block, "blind edit should be blocked");
		assert.match(result.reason, /read-before-write/);
	});

	it("allows editing an existing file after it is read", async () => {
		const p = path.join(tmpDir, "readme.txt");
		writeFileSync(p, "content");
		await h.tool("read", { path: p });
		await h.result("read", { path: p });
		const result = await h.tool("edit", { path: p });
		assert.equal(result, undefined, "edit after read should be allowed");
	});

	it("resets read/write tracking on session_start", async () => {
		const p = path.join(tmpDir, "session.txt");
		await h.tool("write", { path: p, content: "x" }); // record it (file absent)
		writeFileSync(p, "x"); // pi executes the write
		await h.result("write", { path: p });
		await h.session(); // new session clears tracking
		const result = await h.tool("edit", { path: p });
		assert.ok(result && result.block, "tracking should reset between sessions");
		assert.match(result.reason, /read-before-write/);
	});
});

it("protects the active Pi agent directory when overridden", { skip: !process.env.PI_CODING_AGENT_DIR }, async () => {
	const cwd = mkdtempSync(path.join(os.tmpdir(), "guardrails-config-"));
	const native = require("../native/build/Release/addon");
	const violations = JSON.parse(native.checkPath(
		cwd,
		path.join(process.env.PI_CODING_AGENT_DIR, "settings.json"),
		"write",
		os.homedir(),
	));
	assert.ok(violations.some((v) => v.category === "self-disabling"));
});

// ── Audit purification regressions (index.ts) ─────────────────

describe("audit fix: denied read does not mark file as read", () => {
	let outerDir, h;

	beforeEach(async () => {
		outerDir = mkdtempSync(path.join(os.tmpdir(), "guardrails-rbw-"));
		const subDir = path.join(outerDir, "sub");
		fs.mkdirSync(subDir, { recursive: true });
		writeFileSync(path.join(outerDir, "victim.txt"), "never seen");
		h = makeHarness(subDir); // harness is headless: warnings auto-deny
		await h.session();
	});

	it("blocks a blind write after the read was denied", async () => {
		// Read escapes cwd → warning → headless deny. The file must NOT be
		// marked as seen by the denied read.
		const r = await h.tool("read", { path: "../victim.txt" });
		assert.ok(r && r.block, "read outside cwd should be denied headless");
		// Absolute write skips the escape check, so only the read-before-write
		// ledger can stop the clobber.
		const w = await h.tool("write", {
			path: path.join(outerDir, "victim.txt"),
			content: "clobbered",
		});
		assert.ok(w && w.block, "blind write after denied read must be blocked");
		assert.match(w.reason, /read-before-write/);
	});
});

describe("audit fix: symlink read marks its real target", () => {
	let tmpDir, h;

	beforeEach(async () => {
		tmpDir = mkdtempSync(path.join(os.tmpdir(), "guardrails-sym-"));
		h = makeHarness(tmpDir);
		await h.session();
	});

	it("allows editing the real file after reading a symlink to it", () => {
		const victim = path.join(tmpDir, "victim.txt");
		const link = path.join(tmpDir, "link.txt");
		writeFileSync(victim, "content");
		fs.symlinkSync(victim, link);
		return h.tool("read", { path: link }).then(async () => {
			await h.result("read", { path: link });
			const e = await h.tool("edit", { path: victim });
			assert.equal(e, undefined, "real-path edit after symlink read should be allowed");
		});
	});
});

describe("security regressions (Pi hook)", () => {
	let tmpDir, h;
	beforeEach(async () => {
		tmpDir = mkdtempSync(path.join(os.tmpdir(), "guardrails-hook-"));
		h = makeHarness(tmpDir);
		await h.session();
	});

	it("normalizes @ and Unicode spaces before the blind-write check", async () => {
		const p = path.join(tmpDir, "two words.txt");
		writeFileSync(p, "original");
		for (const spelling of ["@" + p, p.replace("two words", "two\u00a0words")]) {
			const decision = await h.tool("write", { path: spelling, content: "replacement" });
			assert.equal(decision?.block, true);
			assert.match(decision.reason, /read-before-write/);
		}
	});

	it("normalizes @ for protected-path checks after a successful read", async () => {
		const target = path.resolve(import.meta.dirname, "../index.ts");
		await h.tool("read", { path: target });
		await h.result("read", { path: target });
		assert.equal((await h.tool("write", { path: "@" + target, content: "replacement" }))?.block, true);
	});

	it("removes only one @ prefix, matching Pi", async () => {
		const literal = path.join(tmpDir, "@file.txt");
		writeFileSync(literal, "original");
		assert.equal((await h.tool("write", { path: "@@file.txt", content: "replacement" }))?.block, true);
	});

	it("a failed actual read does not authorize a write", async () => {
		const entry = import.meta.resolve("@earendil-works/pi-coding-agent");
		const { createReadToolDefinition } = await import(new URL("./core/tools/read.js", entry).href);
		const target = path.join(tmpDir, "existing.txt");
		writeFileSync(target, "original");
		const input = { path: target, offset: 999999 };
		await h.tool("read", input);
		await assert.rejects(createReadToolDefinition(tmpDir).execute("read-test", input), /beyond end/);
		await h.result("read", input, true);
		assert.equal((await h.tool("write", { path: target, content: "replacement" }))?.block, true);
	});

	it("an allowed call without a successful result does not authorize edits", async () => {
		const target = path.join(tmpDir, "existing.txt");
		writeFileSync(target, "original");
		await h.tool("read", { path: target });
		assert.equal((await h.tool("edit", { path: target }))?.block, true);
		await h.result("read", { path: target });
		assert.equal(await h.tool("edit", { path: target }), undefined);
	});

	it("read ledgers are isolated between extension instances", async () => {
		const other = makeHarness(tmpDir);
		await other.session();
		const target = path.join(tmpDir, "existing.txt");
		writeFileSync(target, "original");
		await h.result("read", { path: target });
		assert.equal((await other.tool("edit", { path: target }))?.block, true);
	});

	it("protects the resolved installed Pi executable", (t) => {
		const found = childProcess.spawnSync("which", ["pi"], { encoding: "utf8" });
		if (found.status !== 0) return t.skip("Pi executable unavailable");
		const native = require("../native/build/Release/addon");
		const executable = fs.realpathSync(found.stdout.trim());
		const vs = JSON.parse(native.checkPath(tmpDir, executable, "edit", os.homedir()));
		assert.ok(vs?.some(v => v.category === "self-disabling"));
	});

	it("denies warnings in interactive worker mode and preserves parent prompts", async () => {
		const previous = process.env.PI_GUARDRAILS_MODE;
		let worker;
		try {
			process.env.PI_GUARDRAILS_MODE = "deny";
			worker = makeHarness(tmpDir, { hasUI: true });
		} finally {
			if (previous === undefined) delete process.env.PI_GUARDRAILS_MODE;
			else process.env.PI_GUARDRAILS_MODE = previous;
		}
		await worker.session();
		worker.ctx.ui.custom = worker.ctx.ui.confirm = assert.fail;
		const blocked = [];
		worker.events.on("guardrails:blocked", event => blocked.push(event));
		let status;
		worker.ctx.ui.setStatus = (_, label) => { status = label; };
		for (const command of ["git checkout -- A", "git restore A", "git reset --hard", "git stash"]) {
			const denial = await worker.tool("bash", { command });
			assert.equal(denial.block, true);
			assert.match(denial.reason, /auto-block.*git:.*git show HEAD/);
		}
		assert.match(status, /4 auto-blocks/);
		assert.equal(blocked.length, 4);
		assert.deepEqual(blocked[0], { toolName: "bash", categories: ["git"] });
		assert.equal((await worker.tool("read", { path: "../outside.txt" })).block, true);
		for (const command of ["git diff", "git show HEAD:A", "git status"]) {
			assert.equal(await worker.tool("bash", { command }), undefined);
		}
		h.ctx.hasUI = true;
		h.ctx.ui.custom = async () => true;
		assert.equal(await h.tool("bash", { command: "git stash" }), undefined);
	});

	it("retains Git telemetry when a critical finding takes precedence", async () => {
		const events = [];
		h.events.on("guardrails:blocked", event => events.push(event));
		const result = await h.tool("bash", { command: "git restore -- A && bash -c 'true'" });
		assert.equal(result.block, true);
		assert.match(result.reason, /CRITICAL.*shell-composition/);
		assert.equal(events.length, 1);
		assert.ok(events[0].categories.includes("git"));
		assert.ok(events[0].categories.includes("shell-composition"));
	});

	it("acknowledges strict mode only after checking the installed Git classifier", async () => {
		h.ctx.hasUI = true;
		h.ctx.ui.custom = h.ctx.ui.confirm = assert.fail;
		let ready = false;
		h.events.emit("guardrails:require-deny", { ready: () => { ready = true; } });
		assert.ok(ready);
		h.events.on("guardrails:blocked", () => { throw new Error("observer failed"); });
		assert.equal((await h.tool("bash", { command: "git restore -- A" })).block, true);
	});

	it("Git requires approval, respects denial, and fails closed headless", async () => {
		assert.equal(await h.tool("bash", { command: "git status" }), undefined);
		assert.equal((await h.tool("bash", { command: "git add file" }))?.block, true);
		h.ctx.hasUI = true;
		let answer = false, prompts = 0;
		let overlays = 0;
		h.ctx.ui.custom = async (_factory, options) => {
			assert.equal(options.overlay, true);
			assert.deepEqual(options.blocked, { kind: "permission", message: "Guardrail violation" });
			overlays++;
			return undefined;
		};
		h.ctx.ui.confirm = async (_title, message) => {
			assert.match(message, /\[WARNING\] git:/);
			assert.match(message, /git add file/);
			prompts++;
			return answer;
		};
		assert.equal((await h.tool("bash", { command: "git add file" }))?.block, true);
		answer = true;
		assert.equal(await h.tool("bash", { command: "git add file" }), undefined);
		assert.equal(prompts, 2);
		assert.equal(overlays, 2);
	});

	it("a headless warning does not write terminal notifications or crash", () => {
		const extension = path.resolve(import.meta.dirname, "../index.ts");
		const script = `
			const req = require('node:module').createRequire(${JSON.stringify(extension)});
			const mod = req('jiti')(${JSON.stringify(extension)}, {interopDefault:true})(${JSON.stringify(extension)});
			const handlers = {};
			(typeof mod === 'function' ? mod : mod.default)({on:(name,fn)=>handlers[name]=fn});
			handlers.tool_call({toolName:'read',input:{path:'../outside.txt'}}, {
				cwd:${JSON.stringify(tmpDir)},hasUI:false,
				ui:{setStatus(){},theme:{fg:(_k,s)=>s,bg:(_k,s)=>s}}
			}).then(r=>{if(!r?.block) process.exitCode=2;});
		`;
		const result = childProcess.spawnSync(process.execPath, ["-e", script], {
			env: { ...process.env, PATH: "/nonexistent-guardrails-test" }, encoding: "utf8",
		});
		assert.equal(result.status, 0, result.stderr || String(result.error));
	});

	it("awaits an async Tirith verdict without blocking the event loop", () => {
		const binDir = path.join(tmpDir, "bin");
		fs.mkdirSync(binDir);
		const fakeTirith = path.join(binDir, "tirith");
		writeFileSync(fakeTirith,
			"#!/bin/sh\nsleep 0.15\nprintf '%s\\n' '{\"findings\":[{\"severity\":\"HIGH\",\"rule_id\":\"test_rule\",\"title\":\"Test block\"}]}'\nexit 1\n",
		);
		fs.chmodSync(fakeTirith, 0o755);
		const extension = path.resolve(import.meta.dirname, "../index.ts");
		const script = `
			const req = require('node:module').createRequire(${JSON.stringify(extension)});
			const mod = req('jiti')(${JSON.stringify(extension)}, {interopDefault:true})(${JSON.stringify(extension)});
			const handlers = {};
			(typeof mod === 'function' ? mod : mod.default)({on:(name,fn)=>handlers[name]=fn});
			let timerFired = false;
			setTimeout(() => { timerFired = true; }, 20);
			handlers.tool_call({toolName:'bash',input:{command:'echo safe'}}, {
				cwd:${JSON.stringify(tmpDir)},hasUI:false,
				ui:{setStatus(){},theme:{fg:(_k,s)=>s,bg:(_k,s)=>s}}
			}).then(result => {
				if (!timerFired || !result?.block || !result.reason.includes('test_rule')) process.exitCode = 2;
			}).catch(error => { console.error(error); process.exitCode = 3; });
		`;
		const result = childProcess.spawnSync(process.execPath, ["-e", script], {
			env: { ...process.env, PATH: `${binDir}:${process.env.PATH}` }, encoding: "utf8",
		});
		assert.equal(result.status, 0, result.stderr || String(result.error));
	});
});
