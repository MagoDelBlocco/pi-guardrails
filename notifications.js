import { randomUUID } from "node:crypto";

// OSC 99 limits each unencoded payload to 2048 bytes. Split on Unicode code
// points so every Base64 chunk decodes to valid UTF-8.
function chunks(value) {
	const result = [];
	let chunk = "";
	let bytes = 0;
	for (const character of value) {
		const size = Buffer.byteLength(character, "utf8");
		if (bytes + size > 2048) {
			result.push(chunk);
			chunk = "";
			bytes = 0;
		}
		chunk += character;
		bytes += size;
	}
	if (chunk) result.push(chunk);
	return result;
}

export function buildNotification(summary, body, id = `guardrails-${randomUUID()}`) {
	const parts = [
		...chunks(summary).map((payload) => ({ type: "title", payload })),
		...chunks(body).map((payload) => ({ type: "body", payload })),
	];
	return parts.map(({ type, payload }, index) =>
		`\x1b]99;i=${id}:p=${type}:e=1:d=${index === parts.length - 1 ? 1 : 0};${Buffer.from(payload, "utf8").toString("base64")}\x1b\\`
	).join("");
}

export function notifyUser(summary, body, output = process.stdout) {
	if (!output.isTTY) return;
	try {
		output.write(buildNotification(summary, body));
	} catch {
		// A closed terminal must not interrupt the guardrail decision.
	}
}
