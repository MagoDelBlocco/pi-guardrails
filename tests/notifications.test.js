import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { buildNotification, notifyUser } from "../notifications.js";

function frames(sequence) {
	const matches = [...sequence.matchAll(/\x1b\]99;([^;]*);([^\x1b]*)\x1b\\/g)];
	assert.equal(matches.map((match) => match[0]).join(""), sequence);
	return matches.map(([, metadata, encoded]) => ({
		metadata: Object.fromEntries(metadata.split(":").map((item) => item.split("="))),
		text: Buffer.from(encoded, "base64").toString("utf8"),
		encoded,
	}));
}

describe("OSC 99 notifications", () => {
	it("sends a title and body as one completed notification", () => {
		const parts = frames(buildNotification("Permission needed", "Review this command", "guardrails-test"));
		assert.equal(parts.length, 2);
		assert.deepEqual(parts.map((part) => part.metadata), [
			{ i: "guardrails-test", p: "title", e: "1", d: "0" },
			{ i: "guardrails-test", p: "body", e: "1", d: "1" },
		]);
		assert.deepEqual(parts.map((part) => part.text), ["Permission needed", "Review this command"]);
	});

	it("keeps control characters in encoded payload and chunks long Unicode text", () => {
		const body = "⚠️".repeat(800) + "\x1b]99;;injected\x1b\\";
		const parts = frames(buildNotification("Guardrail", body, "guardrails-test"));
		assert.equal(parts[0].text, "Guardrail");
		assert.equal(parts.slice(1).map((part) => part.text).join(""), body);
		assert.ok(parts.length > 2);
		for (const part of parts) {
			assert.ok(Buffer.byteLength(part.text, "utf8") <= 2048);
			assert.ok(part.encoded.length <= 4096);
			assert.equal(part.metadata.i, "guardrails-test");
		}
		assert.ok(parts.slice(0, -1).every((part) => part.metadata.d === "0"));
		assert.equal(parts.at(-1).metadata.d, "1");
	});

	it("writes only to a terminal", () => {
		let output = "";
		const stream = { isTTY: false, write: (value) => { output += value; } };
		notifyUser("Title", "Body", stream);
		assert.equal(output, "");
		stream.isTTY = true;
		notifyUser("Title", "Body", stream);
		assert.deepEqual(frames(output).map((part) => part.text), ["Title", "Body"]);
	});
});
