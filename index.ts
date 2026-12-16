import { getAgentDir, type ExtensionAPI, type Theme } from "@earendil-works/pi-coding-agent";
import * as path from "node:path";
import * as os from "node:os";
import * as fs from "node:fs";
import { execFile, spawnSync } from "node:child_process";
import { createRequire } from "node:module";
import {
	type Component,
	Key,
	matchesKey,
	truncateToWidth,
	wrapTextWithAnsi,
} from "@earendil-works/pi-tui";

// jiti (pi's TS loader) can't handle .node binaries — use createRequire
// to get a native require that bypasses jiti's module resolution.
const nativeRequire = createRequire(path.resolve(__dirname, "index.ts"));
const native = nativeRequire("./native/build/Release/addon");

interface Violation {
	category: string;
	severity: "critical" | "warning";
	message: string;
}

// ── Resolved paths (cached at startup) ────────────────────────

// Extension root: directory containing this index.ts.
const extensionRoot = __dirname;

// Use Pi's active config directory, including PI_CODING_AGENT_DIR overrides.
const piConfigDir = getAgentDir();

// Tirith binary path (resolved via `which`).
let tirithBinary = "";
try {
	const result = spawnSync("which", ["tirith"], {
		encoding: "utf-8",
		stdio: ["ignore", "pipe", "pipe"],
	});
	if (result.status === 0 && result.stdout) {
		tirithBinary = result.stdout.trim();
	}
} catch {
	// tirith not installed — no protection for it.
}

// Resolve npm's launcher symlink, then find the package owning the executable.
let piInstallDir = "/nonexistent";
try {
	const result = spawnSync("which", ["pi"], {
		encoding: "utf-8",
		stdio: ["ignore", "pipe", "pipe"],
	});
	if (result.status === 0 && result.stdout) {
		piInstallDir = path.dirname(fs.realpathSync(result.stdout.trim()));
		for (let dir = piInstallDir; ; dir = path.dirname(dir)) {
			if (fs.existsSync(path.join(dir, "package.json"))) {
				piInstallDir = dir;
				break;
			}
			if (path.dirname(dir) === dir) break;
		}
	}
} catch {
	// pi not found — unlikely but safe to skip.
}

const homeDir = os.homedir();

// Initialize the native addon with protected paths.
native.init(
	extensionRoot,
	piConfigDir,
	piInstallDir,
	tirithBinary || "/nonexistent",
);

// ── Parsing ───────────────────────────────────────────────────

function parseViolations(raw: string): Violation[] | null {
	let parsed: unknown;
	try {
		parsed = JSON.parse(raw);
	} catch {
		// The native layer must always emit valid JSON. If it ever does not
		// (serializer bug, corrupted arg), fail closed: surface a warning
		// violation so the user is prompted instead of the tool_call handler
		// throwing an unhandled exception.
		console.warn(
			`[guardrails] native check returned invalid JSON: ${raw.slice(0, 200)}`,
		);
		return [
			{
				category: "guardrails-internal",
				severity: "warning",
				message:
					"Guardrail check returned an unparseable result; review this operation manually.",
			},
		];
	}
	if (parsed === null) return null;
	if (Array.isArray(parsed)) return parsed as Violation[];
	return [parsed as Violation];
}

function checkPathTool(
	cwd: string,
	targetPath: string,
	operation: "read" | "write" | "edit",
): Violation[] | null {
	const raw = native.checkPath(cwd, targetPath, operation, homeDir) as string;
	return parseViolations(raw);
}

function checkBashCommand(command: string, cwd: string): Violation[] | null {
	const raw = native.checkCommand(command, homeDir, cwd) as string;
	return parseViolations(raw);
}

// ── Tirith integration ────────────────────────────────────────
// Calls `tirith check --json --non-interactive <cmd>` to run URL-based
// security analysis (download-and-execute, cloaking, etc.).
// execFile does not invoke a shell. Await its verdict before allowing bash,
// while leaving Pi's event loop responsive during the check.

function checkTirith(command: string): Promise<Violation[] | null> {
	if (!tirithBinary) return Promise.resolve(null);

	return new Promise((resolve) => {
		try {
			execFile(
				tirithBinary,
				["check", "--json", "--non-interactive", command],
				{
					encoding: "utf-8",
					cwd: homeDir,
					timeout: 10_000,
					killSignal: "SIGKILL",
					maxBuffer: 1024 * 1024,
				},
				(error, stdout) => {
				const code = error?.code;
				if (error && code !== 1 && code !== 2) {
					console.warn(
						`[guardrails] Tirith check ${error.killed ? "timed out after 10s" : `failed (${code || error.message})`}; proceeding without tirith analysis`,
					);
					resolve(null);
					return;
				}
					// Exit 1 (block) and 2 (warn) still carry JSON findings.
					let parsed: any = null;
					try {
						parsed = JSON.parse(stdout);
					} catch {
						// Missing or invalid JSON degrades like the previous implementation.
					}
					try {
						if (parsed && Array.isArray(parsed.findings) && parsed.findings.length > 0) {
							resolve(parsed.findings.map((f: any) => {
								const severity: "critical" | "warning" =
									f.severity === "HIGH" || f.severity === "CRITICAL"
										? "critical"
										: "warning";
								const title = f.title || f.rule_id || "tirith finding";
								const desc =
									typeof f.description === "string"
										? f.description.split("\n")[0]
										: "";
								return {
									category: f.rule_id || "tirith",
									severity,
									message: desc ? `${title}: ${desc}` : title,
								};
							}));
							return;
						}
					} catch (err: any) {
						console.warn(`[guardrails] Tirith returned invalid findings: ${err.message || err}`);
				}
					resolve(null);
				},
			);
		} catch (err: any) {
			console.warn(`[guardrails] Tirith check failed: ${err.message || err}`);
			resolve(null);
		}
	});
}



function formatViolationPrompt(violations: Violation[]): string {
	return violations
		.map((v) => `[${v.severity.toUpperCase()}] ${v.category}: ${v.message}`)
		.join("\n");
}

// ── Confirm UI (overlay box matching ask_user styling) ─────────

const BOX_BORDER_LEFT = "│ ";
const BOX_BORDER_RIGHT = " │";
const BOX_BORDER_OVERHEAD = BOX_BORDER_LEFT.length + BOX_BORDER_RIGHT.length;

/** Top box border with optional title — mirrors ask_user styling. */
class BoxBorderTop implements Component {
	private color: (s: string) => string;
	private title?: string;
	private titleColor?: (s: string) => string;
	constructor(
		color: (s: string) => string,
		title?: string,
		titleColor?: (s: string) => string,
	) {
		this.color = color;
		this.title = title;
		this.titleColor = titleColor;
	}
	invalidate(): void {}
	render(width: number): string[] {
		const inner = Math.max(0, width - 2);
		if (!this.title || inner < this.title.length + 4) {
			return [this.color(`╭${"─".repeat(inner)}╮`)];
		}
		const label = ` ${this.title} `;
		const remaining = inner - 1 - label.length;
		const titleStyle = this.titleColor ?? this.color;
		return [
			this.color("╭─") +
				titleStyle(label) +
				this.color("─".repeat(Math.max(0, remaining)) + "╮"),
		];
	}
}

/** Bottom box border with optional label — mirrors ask_user styling. */
class BoxBorderBottom implements Component {
	private color: (s: string) => string;
	private label?: string;
	private labelColor?: (s: string) => string;
	constructor(
		color: (s: string) => string,
		label?: string,
		labelColor?: (s: string) => string,
	) {
		this.color = color;
		this.label = label;
		this.labelColor = labelColor;
	}
	invalidate(): void {}
	render(width: number): string[] {
		const inner = Math.max(0, width - 2);
		if (!this.label || inner < this.label.length + 4) {
			return [this.color(`╰${"─".repeat(inner)}╯`)];
		}
		const tag = ` ${this.label} `;
		const leftDashes = inner - tag.length - 1;
		const style = this.labelColor ?? this.color;
		return [
			this.color("╰" + "─".repeat(Math.max(0, leftDashes))) +
				style(tag) +
				this.color("─╯"),
		];
	}
}

/**
 * Confirm prompt component — styled as an overlay box matching ask_user.
 * Shows a message with [Yes] / [No] options, navigable with arrow keys.
 * Implements Component directly (not Container) to avoid input routing issues.
 */
class ConfirmComponent implements Component {
	private message: string;
	private theme: Theme;
	private onDone: (result: boolean | null) => void;
	private selectedIndex = 0;
	private choices = ["Yes", "No"];

	// Focusable — the TUI framework uses this to route input.
	private _focused = false;
	get focused(): boolean {
		return this._focused;
	}
	set focused(value: boolean) {
		this._focused = value;
	}

	constructor(
		message: string,
		theme: Theme,
		onDone: (result: boolean | null) => void,
	) {
		this.message = message;
		this.theme = theme;
		this.onDone = onDone;
	}

	invalidate(): void {}

	render(width: number): string[] {
		const innerWidth = Math.max(1, width - BOX_BORDER_OVERHEAD);
		const borderColor = (s: string) => this.theme.fg("accent", s);
		const titleColor = (s: string) => this.theme.fg("dim", this.theme.bold(s));
		const bgFn = (s: string) => this.theme.bg("selectedBg", s);

		// Build inner content
		const lines: string[] = [];

		// Title
		lines.push(this.theme.fg("accent", this.theme.bold("Permission required")));
		lines.push("");

		// Message (wrapped)
		const wrapped = wrapTextWithAnsi(
			this.message,
			Math.max(10, innerWidth - 2),
		);
		for (const line of wrapped) {
			lines.push(this.theme.fg("text", line));
		}
		lines.push("");

		// Choices
		for (let i = 0; i < this.choices.length; i++) {
			const selected = i === this.selectedIndex;
			const prefix = selected ? this.theme.fg("accent", "→") : " ";
			const label = selected
				? this.theme.fg("accent", this.theme.bold(this.choices[i]))
				: this.theme.fg("text", this.theme.bold(this.choices[i]));
			lines.push(`${prefix}  ${label}`);
		}
		lines.push("");

		// Help text
		lines.push(
			this.theme.fg("dim", "↑↓ navigate  •  enter confirm  •  esc cancel"),
		);
		lines.push("");

		// Render with borders
		const firstBorder = new BoxBorderTop(
			borderColor,
			"guardrails",
			titleColor,
		).render(width)[0];
		const lastBorder = new BoxBorderBottom(
			borderColor,
			"permission",
			(s: string) => this.theme.fg("dim", s),
		).render(width)[0];

		const bordered = lines.map((line) => {
			const padded = truncateToWidth(line, innerWidth, "", true);
			const fullLine = `${borderColor(BOX_BORDER_LEFT)}${padded}${borderColor(BOX_BORDER_RIGHT)}`;
			return bgFn(fullLine);
		});

		return [bgFn(firstBorder), ...bordered, bgFn(lastBorder)];
	}

	handleInput(data: string): void {
		if (matchesKey(data, Key.escape)) {
			this.onDone(null);
			return;
		}

		if (matchesKey(data, Key.up) || matchesKey(data, Key.ctrl("k"))) {
			this.selectedIndex =
				this.selectedIndex === 0
					? this.choices.length - 1
					: this.selectedIndex - 1;
			return;
		}

		if (matchesKey(data, Key.down) || matchesKey(data, Key.ctrl("j"))) {
			this.selectedIndex =
				this.selectedIndex === this.choices.length - 1
					? 0
					: this.selectedIndex + 1;
			return;
		}

		if (matchesKey(data, Key.enter)) {
			this.onDone(this.selectedIndex === 0);
			return;
		}
	}
}

// ── Confirm helper ────────────────────────────────────────────
// Wraps ctx.ui.custom() with ConfirmComponent, falling back to ctx.ui.confirm()
// in RPC/headless mode where custom() returns undefined.

async function askConfirm(
	ctx: { hasUI?: boolean; ui?: { custom: Function; confirm: Function } },
	message: string,
): Promise<boolean> {
	if (!ctx.hasUI || !ctx.ui) return false;

	const customResult = await ctx.ui.custom(
		(
			_tui: any,
			theme: Theme,
			_keybindings: any,
			done: (result: boolean | null) => void,
		) => new ConfirmComponent(message, theme, done),
		{
			overlay: true,
			blocked: { kind: "permission", message: "Guardrail violation" },
			overlayOptions: {
				anchor: "center" as const,
				width: "92%",
				minWidth: 40,
				maxHeight: "85%",
				margin: 1,
			},
		},
	);

	if (customResult !== undefined) {
		return !!(customResult as any);
	}

	// RPC/headless fallback
	const result = await ctx.ui.confirm("Guardrail violation", `${message}`);
	return !!result;
}

// ── Read-before-write state ──────────────────────────────────
// Match Pi's path spelling normalization before any native or ledger checks.
// Keep relative paths relative here so the native cwd-escape rule still applies.
function toolPath(filePath: string): string {
	return (filePath.startsWith("@") ? filePath.slice(1) : filePath)
		.replace(/[\u00A0\u2000-\u200A\u202F\u205F\u3000]/g, " ");
}

/**
 * Normalize a file path for comparison.
 * Expands ~, resolves relative paths against cwd, then canonicalizes
 * symlinks with realpathSync so the ledger matches the bytes the tools
 * actually open. This keeps native checks (weakly_canonical) and the
 * read-before-write ledger consistent: reading a symlink marks its real
 * target as read, and vice versa.
 * If the path (or its parent directory) does not exist yet, falls back
 * to the lexically resolved path.
 */
function normalizePath(filePath: string, cwd: string): string {
    let resolved = filePath;
    // Expand tilde
    if (resolved.startsWith("~/")) {
        resolved = path.join(homeDir, resolved.slice(2));
    } else if (resolved === "~") {
        resolved = homeDir;
    }
    // Resolve relative paths against cwd
    if (!path.isAbsolute(resolved)) {
        resolved = path.resolve(cwd, resolved);
    }
    // Canonicalize symlinks (best-effort: the target may not exist yet).
    try {
        return fs.realpathSync(resolved);
    } catch {
        // Fall back to canonicalizing the existing parent directory.
    }
    try {
        return path.join(fs.realpathSync(path.dirname(resolved)), path.basename(resolved));
    } catch {
        return resolved;
    }
}

// ── Extension ──────────────────────────────────────────────────

export default function (pi: ExtensionAPI) {
	let autoDenialCount = 0;
	const mode = process.env.PI_GUARDRAILS_MODE;
	// Unrecognized explicit settings must never open an unattended prompt.
	let denyWarnings = Boolean(mode && mode !== "interactive");
	// Only successful tool results count as having seen or created a file.
	const readPaths = new Set<string>();
	pi.on("tool_result", async (event, ctx) => {
		if (event.isError || !["read", "write", "edit"].includes(event.toolName)) return;
		const filePath = (event.input as { path?: string }).path;
		if (typeof filePath === "string") readPaths.add(normalizePath(toolPath(filePath), ctx.cwd));
	});
	pi.on("session_start", async (_event, ctx) => {
		autoDenialCount = 0;
		readPaths.clear();
		ctx.ui.setStatus(
			"guardrails",
			ctx.ui.theme.bg("toolSuccessBg", ctx.ui.theme.fg("success", "guardrails: active")),
		);
	});

	function updateStatus(ctx: {
		ui: { setStatus: Function; theme: { bg: Function; fg: Function } };
	}) {
		const label =
			autoDenialCount === 0
				? "guardrails: active"
				: `guardrails: ${autoDenialCount} auto-block${autoDenialCount !== 1 ? "s" : ""}`;
		ctx.ui.setStatus(
			"guardrails",
			ctx.ui.theme.bg("toolSuccessBg", ctx.ui.theme.fg("success", label)),
		);
	}

	function autoBlock(ctx: Parameters<typeof updateStatus>[0], toolName: string, violations: Violation[]) {
		autoDenialCount++;
		// Include Git in telemetry even if a different rule takes precedence.
		const categories = [...new Set(violations.map(v => v.category))];
		const critical = violations.filter(v => v.severity === "critical");
		const reason = formatViolationPrompt(critical.length ? critical : violations).slice(0, 1200);
		// Metrics and UI failures must never undo a block.
		try { pi.events?.emit("guardrails:blocked", { toolName, categories }); }
		catch { /* Optional observer. */ }
		try { updateStatus(ctx); }
		catch { /* A headless host may omit the status UI. */ }
		const hint = categories.includes("git") ? " Inspect the baseline with git show HEAD:path/to/file or git diff." : "";
		return { block: true, reason: `Guardrail (auto-block): ${reason}${hint}` };
	}

	pi.on("tool_call", async (event, ctx) => {
		// ── Path-based tools: read, write, edit ────────────────
		if (
			event.toolName === "read" ||
			event.toolName === "write" ||
			event.toolName === "edit"
		) {
			const rawPath = (event.input as { path?: string }).path;
			const filePath = typeof rawPath === "string" ? toolPath(rawPath) : undefined;
			if (filePath) {
				let violations = checkPathTool(
					ctx.cwd,
					filePath,
					event.toolName as "read" | "write" | "edit",
				);

				// ── Read-before-write check ──────────────────────
				// For write/edit: if the target file exists on disk and was
				// not read first, auto-block with a critical violation.
				if (event.toolName === "write" || event.toolName === "edit") {
					const normalized = normalizePath(filePath, ctx.cwd);
					if (!readPaths.has(normalized)) {
						try {
							if (fs.existsSync(normalized)) {
								const rbwViolation: Violation = {
									category: "read-before-write",
									severity: "critical",
									message: `File '${filePath}' was not read before ${event.toolName} operation. Read it first to avoid blind edits.`,
								};
								if (violations) {
									violations.push(rbwViolation);
								} else {
									violations = [rbwViolation];
								}
							}
						} catch (err) {
							// fs.existsSync threw (e.g., permission denied on parent dir).
							// Skip this guardrail — the native path checks still apply.
							console.warn(`[guardrails] existsSync check failed: ${err}`);
						}
					}
				}

				// ── Shell-init content check ─────────────────────
				// For write operations, check if the new content would remove
				// guardrail initialization lines from a shell init file.
				if (event.toolName === "write") {
					const newContent = (event.input as { content?: string }).content;
					if (typeof newContent === "string") {
						const contentRaw = native.checkShellInitContent(
							filePath,
							newContent,
							homeDir,
							ctx.cwd,
						) as string;
						const contentViolations = parseViolations(contentRaw);
						if (contentViolations) {
							// Merge into the violation list; the unified decision block
							// below handles critical auto-block vs. warning prompt.
							violations = violations
								? [...violations, ...contentViolations]
								: contentViolations;
						}
					}
				}

				if (violations) {
					if (denyWarnings || !ctx.hasUI || !ctx.ui || violations.some(v => v.severity === "critical")) {
						return autoBlock(ctx, event.toolName, violations);
					}
					const prompt = formatViolationPrompt(violations);
					const allowed = await askConfirm(ctx, `${prompt}\n\nAllow access?`);
					if (!allowed) {
						return { block: true, reason: "Guardrail: access denied by user" };
					}
				}
			}
		}

		// ── Bash tool ─────────────────────────────────────────
		if (event.toolName === "bash") {
			const command = (event.input as { command?: string }).command;
			if (command) {
				// Combine native guardrail checks with tirith URL analysis.
				const violations: Violation[] = [];
				const nativeViolations = checkBashCommand(command, ctx.cwd);
				if (nativeViolations) violations.push(...nativeViolations);
				if (violations.some(v => v.severity === "critical")) return autoBlock(ctx, event.toolName, violations);
				const tirithViolations = await checkTirith(command);
				if (tirithViolations) violations.push(...tirithViolations);

				if (violations.length > 0) {
					if (denyWarnings || !ctx.hasUI || !ctx.ui || violations.some(v => v.severity === "critical")) {
						return autoBlock(ctx, event.toolName, violations);
					}
					const prompt = formatViolationPrompt(violations);
					const allowed = await askConfirm(
						ctx,
						`${prompt}\n\nAllow this command?`,
					);
					if (!allowed) {
						return { block: true, reason: "Guardrail: command denied by user" };
					}
				}
			}
		}
	});

	// A worker can require stricter enforcement regardless of extension load
	// order. Never let a bus message relax the policy for this instance.
	pi.events?.on("guardrails:require-deny", (request: unknown) => {
		const ready = (request as { ready?: () => void } | undefined)?.ready;
		if (typeof ready !== "function") return;
		denyWarnings = true;
		// Check the installed native binary too, in case it predates Git rules.
		const checks = ["git restore -- guardrails-probe", "git checkout -- guardrails-probe", "git stash", "git reset --hard"];
		if (checks.every(command => checkBashCommand(command, process.cwd())?.some(v => v.category === "git"))) ready();
	});
}
