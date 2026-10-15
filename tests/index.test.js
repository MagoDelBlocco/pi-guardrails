/**
 * TypeScript-layer tests for index.ts (the extension entry point).
 *
 * These drive the real `tool_call` hook through a fake `pi` / `ctx` so the
 * session-scoped read-before-write tracking is exercised end to end.
 *
 * Run with: node --test tests/index.test.js
 */

import { describe, it, beforeEach } from "node:test";
import assert from "node:assert/strict";
import { createRequire } from "node:module";
import * as path from "node:path";
import * as fs from "node:fs";
import * as os from "node:os";
import { mkdtempSync, writeFileSync } from "node:fs";

const require = createRequire(import.meta.url);

// Load the TypeScript extension through pi's TS loader (jiti).
const jiti = require("jiti")(import.meta.url, { interopDefault: true });
const extensionFactory = jiti("../index.ts");

// ── Fake pi / ctx harness ────────────────────────────────────────

function makeHarness(cwd) {
	const handlers = {};
	const pi = {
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

	return {
		async session() {
			await handlers.session_start({}, ctx);
		},
		async tool(toolName, input) {
			return handlers.tool_call({ toolName, input }, ctx);
		},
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
		const result = await h.tool("edit", { path: p });
		assert.equal(result, undefined, "edit after read should be allowed");
	});

	it("resets read/write tracking on session_start", async () => {
		const p = path.join(tmpDir, "session.txt");
		await h.tool("write", { path: p, content: "x" }); // record it (file absent)
		writeFileSync(p, "x"); // pi executes the write
		await h.session(); // new session clears tracking
		const result = await h.tool("edit", { path: p });
		assert.ok(result && result.block, "tracking should reset between sessions");
		assert.match(result.reason, /read-before-write/);
	});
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
			const e = await h.tool("edit", { path: victim });
			assert.equal(e, undefined, "real-path edit after symlink read should be allowed");
		});
	});
});
