// Pure TypeScript core for Agent MCP Inspector. Zero Obsidian or network dependencies.

export type McpClientKind =
	| 'claude-desktop'
	| 'cursor'
	| 'project-mcp'
	| 'vault-snippet'
	| 'generic';

export type McpTransport = 'stdio' | 'sse' | 'streamable-http' | 'unknown';

export type McpIssueSeverity = 'error' | 'warning' | 'info';

export type McpIssueCode =
	| 'json-syntax-error'
	| 'missing-servers-root'
	| 'invalid-servers-root'
	| 'duplicate-server-key'
	| 'invalid-server-entry'
	| 'missing-command'
	| 'invalid-url'
	| 'invalid-args'
	| 'invalid-env'
	| 'secret-leak-env'
	| 'secret-leak-arg';

export interface McpValidationIssue {
	readonly severity: McpIssueSeverity;
	readonly code: McpIssueCode;
	readonly serverName: string | null;
	readonly field: string | null;
	readonly line: number | null;
	readonly message: string;
	readonly maskedPreview: string | null;
}

export interface McpEnvEntry {
	readonly key: string;
	readonly isPlaceholder: boolean;
	readonly isSecretRisk: boolean;
	readonly maskedValue: string;
}

export interface McpServerRecord {
	readonly name: string;
	readonly transport: McpTransport;
	readonly command: string | null;
	readonly url: string | null;
	readonly args: readonly string[];
	readonly envCount: number;
	readonly envKeys: readonly string[];
	readonly envEntries: readonly McpEnvEntry[];
	readonly disabled: boolean;
	readonly secretLeakCount: number;
	readonly issueCount: number;
}

export interface McpInspectionSummary {
	readonly serverCount: number;
	readonly errorCount: number;
	readonly warningCount: number;
	readonly infoCount: number;
	readonly secretLeakCount: number;
	readonly duplicateKeyCount: number;
	readonly totalEnvKeys: number;
	readonly validJson: boolean;
}

export interface McpInspectionResult {
	readonly label: string;
	readonly sourcePath: string;
	readonly client: McpClientKind;
	readonly rootKey: 'mcpServers' | 'servers' | null;
	readonly servers: readonly McpServerRecord[];
	readonly issues: readonly McpValidationIssue[];
	readonly summary: McpInspectionSummary;
	readonly rawJson: string;
}

export interface ExtractedMcpSnippet {
	readonly sourcePath: string;
	readonly label: string;
	readonly lineStart: number;
	readonly rawJson: string;
}

export interface RedactedConfigResult {
	readonly ok: boolean;
	readonly redactedJson: string;
	readonly redactedEnvCount: number;
	readonly redactedArgCount: number;
	readonly error: string | null;
}

export type McpServerDiffStatus = 'added' | 'removed' | 'modified' | 'unchanged';

export interface McpServerFieldDiff {
	readonly field: 'transport' | 'command' | 'url' | 'args' | 'disabled' | 'env';
	readonly leftSummary: string;
	readonly rightSummary: string;
}

export interface McpServerDiffEntry {
	readonly name: string;
	readonly status: McpServerDiffStatus;
	readonly left: McpServerRecord | null;
	readonly right: McpServerRecord | null;
	readonly fieldDiffs: readonly McpServerFieldDiff[];
	readonly envKeysAdded: readonly string[];
	readonly envKeysRemoved: readonly string[];
	readonly envKeysChanged: readonly string[];
}

export interface McpConfigDiff {
	readonly leftLabel: string;
	readonly rightLabel: string;
	readonly leftClient: McpClientKind;
	readonly rightClient: McpClientKind;
	readonly addedCount: number;
	readonly removedCount: number;
	readonly modifiedCount: number;
	readonly unchangedCount: number;
	readonly leftSecretLeaks: number;
	readonly rightSecretLeaks: number;
	readonly secretLeakDelta: number;
	readonly entries: readonly McpServerDiffEntry[];
}

export type MergeStrategy = 'prefer-left' | 'prefer-right' | 'union-rename';
export type ExportMode = 'redacted' | 'templated';

export interface MergedConfigResult {
	readonly ok: boolean;
	readonly mergedJson: string;
	readonly totalServers: number;
	readonly conflictsResolved: number;
	readonly redactedEnvCount: number;
	readonly redactedArgCount: number;
	readonly warnings: readonly string[];
}

export const MANAGED_BLOCK_START = '<!-- agent-mcp-inspector:start -->';
export const MANAGED_BLOCK_END = '<!-- agent-mcp-inspector:end -->';

const SECRET_KEY_RE =
	/(API_?KEY|ACCESS_?TOKEN|AUTH_?TOKEN|TOKEN|SECRET|PASSWORD|PASSWD|PWD|PRIVATE_?KEY|CREDENTIAL|BEARER|PAT\b|CLIENT_SECRET|SIGNING_KEY|WEBHOOK_SECRET|DATABASE_URL|CONNECTION_STRING|COOKIE|SESSION_ID)/i;

const NON_SECRET_VALUE_RE = /^(true|false|yes|no|on|off|null|none|auto|default|debug|info|warn|error|stdio|sse|http|https|\d+)$/i;

const PLACEHOLDER_RE =
	/^(\$\{(?:env:|input:)?[A-Za-z_][A-Za-z0-9_.-]*\}|\$[A-Za-z_][A-Za-z0-9_]*|%[A-Za-z_][A-Za-z0-9_]*%|\{\{[A-Za-z0-9_.-]+\}\}|<[^>\s]{2,}>|YOUR_[A-Z0-9_]+|REPLACE_[A-Z0-9_]+|CHANGEME|PLACEHOLDER|EXAMPLE_[A-Z0-9_]+|xxx+|REDACTED)$/i;

const SECRET_VALUE_PATTERNS: ReadonlyArray<{ readonly label: string; readonly re: RegExp }> = [
	{ label: 'Anthropic API key', re: /\bsk-ant-[A-Za-z0-9_-]{16,}\b/ },
	{ label: 'OpenAI API key', re: /\bsk-(?:proj-)?[A-Za-z0-9_-]{16,}\b/ },
	{ label: 'GitHub fine-grained token', re: /\bgithub_pat_[A-Za-z0-9_]{20,}\b/ },
	{ label: 'GitHub token', re: /\bgh[pous]_[A-Za-z0-9]{20,}\b/ },
	{ label: 'Slack token', re: /\bxox[baprs]-[A-Za-z0-9-]{16,}\b/ },
	{ label: 'Google API key', re: /\bAIza[0-9A-Za-z_-]{30,}\b/ },
	{ label: 'AWS access key', re: /\bAKIA[0-9A-Z]{16}\b/ },
	{ label: 'Stripe secret key', re: /\b[sr]k_live_[A-Za-z0-9]{16,}\b/ },
	{ label: 'Hugging Face token', re: /\bhf_[A-Za-z0-9]{20,}\b/ },
	{ label: 'Bearer token', re: /^Bearer\s+[A-Za-z0-9._~+/=-]{16,}$/i },
	{ label: 'JWT token', re: /^eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}$/ },
	{
		label: 'URL with embedded credentials',
		re: /^[a-zA-Z][a-zA-Z0-9+.-]*:\/\/[^/\s:@]+:(?!\$\{[^}]+\})[^/\s@]{4,}@[^\s]+$/,
	},
];

export function normalizeVaultPath(raw: string): string {
	return raw.replace(/\\/g, '/').replace(/^\/+/, '').replace(/\/+$/, '').trim();
}

export function normalizeFolderPath(raw: string): string {
	return normalizeVaultPath(raw).replace(/\/{2,}/g, '/');
}

export function slugifyName(raw: string, fallback = 'mcp-config'): string {
	const cleaned = raw
		.toLowerCase()
		.replace(/[^a-z0-9]+/g, '-')
		.replace(/^-+|-+$/g, '')
		.slice(0, 64);
	return cleaned || fallback;
}

export function detectEol(text: string): '\r\n' | '\n' {
	return text.includes('\r\n') ? '\r\n' : '\n';
}

export function normalizeEol(text: string, eol: '\r\n' | '\n'): string {
	const lf = text.replace(/\r\n/g, '\n');
	return eol === '\r\n' ? lf.replace(/\n/g, '\r\n') : lf;
}

export function detectClientKind(pathOrLabel: string): McpClientKind {
	const lower = pathOrLabel.replace(/\\/g, '/').toLowerCase();
	if (lower.includes('claude_desktop_config') || lower.includes('claude-desktop') || lower.includes('claude desktop')) {
		return 'claude-desktop';
	}
	if (lower.includes('.cursor/') || lower.includes('cursor')) {
		return 'cursor';
	}
	if (lower.endsWith('.mcp.json') || lower.includes('/.mcp.json') || lower === 'mcp.json') {
		return 'project-mcp';
	}
	if (lower.endsWith('.md') || lower.includes('#snippet')) {
		return 'vault-snippet';
	}
	return 'generic';
}

const EMBEDDED_PLACEHOLDER_RE = /\$\{(?:env:|input:)?[A-Za-z_][A-Za-z0-9_.-]*\}/;

export function isEnvPlaceholder(value: string): boolean {
	const trimmed = value.trim();
	if (!trimmed) return false;
	return PLACEHOLDER_RE.test(trimmed);
}

export function detectSecretPattern(value: string): string | null {
	const trimmed = value.trim();
	if (!trimmed || isEnvPlaceholder(trimmed)) return null;
	for (const pattern of SECRET_VALUE_PATTERNS) {
		if (pattern.re.test(trimmed)) {
			return pattern.label;
		}
	}
	return null;
}

export function isSecretEnvKeyName(key: string): boolean {
	return SECRET_KEY_RE.test(key);
}

export function isSecretEnvValue(key: string, value: string): { isSecret: boolean; reason: string | null } {
	const trimmed = value.trim();
	if (!trimmed || isEnvPlaceholder(trimmed)) {
		return { isSecret: false, reason: null };
	}
	const patternHit = detectSecretPattern(trimmed);
	if (patternHit) {
		return { isSecret: true, reason: patternHit };
	}
	if (EMBEDDED_PLACEHOLDER_RE.test(trimmed)) {
		return { isSecret: false, reason: null };
	}
	if (
		isSecretEnvKeyName(key) &&
		trimmed.length >= 8 &&
		!NON_SECRET_VALUE_RE.test(trimmed) &&
		!/^(\/|\.\/|\.\.\/|[A-Za-z]:\\)/.test(trimmed)
	) {
		return { isSecret: true, reason: `hardcoded literal in sensitive env key ${key}` };
	}
	return { isSecret: false, reason: null };
}

export function maskSecretValue(value: string): string {
	const trimmed = value.trim();
	if (trimmed.length <= 6) return '***';
	if (trimmed.length <= 12) return `${trimmed.slice(0, 2)}...${trimmed.slice(-2)}`;
	return `${trimmed.slice(0, 4)}...${trimmed.slice(-3)}`;
}

const CREDENTIAL_URL_CAPTURE_RE =
	/^([a-zA-Z][a-zA-Z0-9+.-]*:\/\/[^/\s:@]+):(?!\$\{[^}]+\})([^/\s@]{4,})(@[^\s]+)$/;

export function maskArgForDisplay(arg: string): string {
	const hit = extractArgSecret(arg);
	if (!hit.isSecret) return arg;
	if (hit.isKeyValueSplit) {
		const eqIdx = arg.indexOf('=');
		return `${arg.slice(0, eqIdx)}=${maskSecretValue(hit.secretPart)}`;
	}
	const urlMatch = arg.match(CREDENTIAL_URL_CAPTURE_RE);
	if (urlMatch) {
		return `${urlMatch[1]}:***@${urlMatch[3]!.slice(1)}`;
	}
	return maskSecretValue(hit.secretPart);
}

export function sanitizeEnvPlaceholderName(rawKey: string, fallback = 'MCP_SECRET'): string {
	const cleaned = rawKey
		.replace(/[^A-Za-z0-9_]+/g, '_')
		.replace(/^_+|_+$/g, '')
		.toUpperCase();
	if (!cleaned) return fallback;
	return /^[0-9]/.test(cleaned) ? `MCP_${cleaned}` : cleaned;
}

/**
 * Strips JSONC line/block comments and trailing commas while preserving string literals
 * and newline positions so line numbers stay accurate.
 */
export function stripJsonCommentsAndTrailingCommas(raw: string): string {
	const len = raw.length;
	let out = '';
	let i = 0;
	let inString = false;

	while (i < len) {
		const ch = raw[i]!;
		if (inString) {
			out += ch;
			if (ch === '\\' && i + 1 < len) {
				out += raw[i + 1]!;
				i += 2;
				continue;
			}
			if (ch === '"') {
				inString = false;
			}
			i += 1;
			continue;
		}

		if (ch === '"') {
			inString = true;
			out += ch;
			i += 1;
			continue;
		}

		if (ch === '/' && i + 1 < len && raw[i + 1] === '/') {
			i += 2;
			while (i < len && raw[i] !== '\n') {
				i += 1;
			}
			continue;
		}

		if (ch === '/' && i + 1 < len && raw[i + 1] === '*') {
			i += 2;
			while (i < len) {
				if (raw[i] === '*' && i + 1 < len && raw[i + 1] === '/') {
					i += 2;
					break;
				}
				if (raw[i] === '\n') {
					out += '\n';
				}
				i += 1;
			}
			continue;
		}

		out += ch;
		i += 1;
	}

	// Remove trailing commas before closing '}' or ']' outside string literals.
	let finalOut = '';
	inString = false;
	for (let j = 0; j < out.length; j += 1) {
		const ch = out[j]!;
		if (inString) {
			finalOut += ch;
			if (ch === '\\' && j + 1 < out.length) {
				finalOut += out[j + 1]!;
				j += 1;
				continue;
			}
			if (ch === '"') {
				inString = false;
			}
			continue;
		}
		if (ch === '"') {
			inString = true;
			finalOut += ch;
			continue;
		}
		if (ch === ',') {
			let k = j + 1;
			while (k < out.length && (out[k] === ' ' || out[k] === '\t' || out[k] === '\r' || out[k] === '\n')) {
				k += 1;
			}
			if (k < out.length && (out[k] === '}' || out[k] === ']')) {
				continue;
			}
		}
		finalOut += ch;
	}

	return finalOut;
}

function parseJsonOrJsonc(cleaned: string): unknown {
	try {
		return JSON.parse(cleaned);
	} catch (strictErr) {
		const stripped = stripJsonCommentsAndTrailingCommas(cleaned);
		if (stripped === cleaned) {
			throw strictErr;
		}
		return JSON.parse(stripped);
	}
}

/**
 * Extracts fenced JSON/JSONC blocks containing "mcpServers" or "servers" from a Markdown note.
 */
export function extractMcpJsonSnippetsFromMarkdown(
	markdown: string,
	sourcePath: string,
): ExtractedMcpSnippet[] {
	const lines = markdown.replace(/\r\n/g, '\n').split('\n');
	const snippets: ExtractedMcpSnippet[] = [];
	let inFence = false;
	let fenceChar = '';
	let fenceLen = 0;
	let fenceLang = '';
	let fenceStartLine = 0;
	let buffer: string[] = [];

	for (let i = 0; i < lines.length; i += 1) {
		const line = lines[i]!;
		if (!inFence) {
			const openMatch = line.match(/^\s*(`{3,}|~{3,})\s*([a-zA-Z0-9_-]*)(?:\s+.*)?$/);
			if (openMatch) {
				inFence = true;
				fenceChar = openMatch[1]![0]!;
				fenceLen = openMatch[1]!.length;
				fenceLang = (openMatch[2] ?? '').toLowerCase();
				fenceStartLine = i + 1;
				buffer = [];
			}
			continue;
		}

		const closeRe = new RegExp(`^\\s*${fenceChar}{${fenceLen},}\\s*$`);
		if (closeRe.test(line)) {
			const body = buffer.join('\n').trim();
			const strippedBody = stripJsonCommentsAndTrailingCommas(body).trim();
			const isJsonFence = fenceLang === 'json' || fenceLang === 'jsonc' || fenceLang === '';
			if (isJsonFence && strippedBody.startsWith('{') && /"(?:mcpServers|servers)"\s*:/.test(strippedBody)) {
				snippets.push({
					sourcePath,
					label: `${sourcePath}#L${fenceStartLine}`,
					lineStart: fenceStartLine,
					rawJson: body,
				});
			}
			inFence = false;
			buffer = [];
			continue;
		}
		buffer.push(line);
	}

	return snippets;
}

interface DuplicateKeyHit {
	readonly key: string;
	readonly line: number;
	readonly scope: 'root' | 'servers';
}

/**
 * Pure-TS JSON scanner that detects duplicate keys in the root object and inside
 * `"mcpServers"` / `"servers"` before JSON.parse collapses duplicates.
 */
export function findDuplicateServerKeys(rawJson: string): DuplicateKeyHit[] {
	const text = stripJsonCommentsAndTrailingCommas(rawJson.replace(/^\uFEFF/, ''));
	const hits: DuplicateKeyHit[] = [];
	const len = text.length;
	let i = 0;
	let line = 1;

	type Frame =
		| { kind: 'array' }
		| {
				kind: 'object';
				expectKey: boolean;
				lastKey: string | null;
				seen: Set<string>;
				isRoot: boolean;
				isServersMap: boolean;
		  };

	const stack: Frame[] = [];

	const skipWs = (): void => {
		while (i < len) {
			const ch = text[i]!;
			if (ch === '\n') {
				line += 1;
				i += 1;
			} else if (ch === ' ' || ch === '\t' || ch === '\r') {
				i += 1;
			} else {
				break;
			}
		}
	};

	const readString = (): { value: string; startLine: number } | null => {
		if (text[i] !== '"') return null;
		const startLine = line;
		i += 1;
		let out = '';
		while (i < len) {
			const ch = text[i]!;
			if (ch === '\\') {
				if (i + 1 < len) {
					const next = text[i + 1]!;
					if (next === '"' || next === '\\' || next === '/') out += next;
					else if (next === 'n') out += '\n';
					else if (next === 'r') out += '\r';
					else if (next === 't') out += '\t';
					else out += next;
					i += 2;
					continue;
				}
				return null;
			}
			if (ch === '"') {
				i += 1;
				return { value: out, startLine };
			}
			if (ch === '\n') line += 1;
			out += ch;
			i += 1;
		}
		return null;
	};

	while (i < len) {
		skipWs();
		if (i >= len) break;
		const ch = text[i]!;
		const top = stack[stack.length - 1];

		if (ch === '{') {
			const parentIsRoot = top?.kind === 'object' && top.isRoot;
			const isServersMap =
				parentIsRoot && (top.lastKey === 'mcpServers' || top.lastKey === 'servers');
			stack.push({
				kind: 'object',
				expectKey: true,
				lastKey: null,
				seen: new Set<string>(),
				isRoot: stack.length === 0,
				isServersMap,
			});
			i += 1;
			continue;
		}

		if (ch === '}') {
			if (stack.length > 0 && stack[stack.length - 1]?.kind === 'object') {
				stack.pop();
			}
			i += 1;
			continue;
		}

		if (ch === '[') {
			stack.push({ kind: 'array' });
			i += 1;
			continue;
		}

		if (ch === ']') {
			if (stack.length > 0 && stack[stack.length - 1]?.kind === 'array') {
				stack.pop();
			}
			i += 1;
			continue;
		}

		if (ch === ',') {
			if (top?.kind === 'object') {
				top.expectKey = true;
				top.lastKey = null;
			}
			i += 1;
			continue;
		}

		if (ch === ':') {
			if (top?.kind === 'object') {
				top.expectKey = false;
			}
			i += 1;
			continue;
		}

		if (ch === '"') {
			const str = readString();
			if (!str) break;
			if (top?.kind === 'object' && top.expectKey) {
				top.lastKey = str.value;
				top.expectKey = false;
				if (top.isServersMap || (top.isRoot && (str.value === 'mcpServers' || str.value === 'servers'))) {
					if (top.seen.has(str.value)) {
						hits.push({
							key: str.value,
							line: str.startLine,
							scope: top.isServersMap ? 'servers' : 'root',
						});
					} else {
						top.seen.add(str.value);
					}
				}
			}
			continue;
		}

		// Primitive token (number, true, false, null)
		i += 1;
	}

	return hits;
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
	return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function inferTransport(entry: Record<string, unknown>): McpTransport {
	const explicitRaw =
		typeof entry.transport === 'string'
			? entry.transport
			: typeof entry.type === 'string'
				? entry.type
				: '';
	const explicit = explicitRaw.trim().toLowerCase();
	if (explicit === 'stdio') return 'stdio';
	if (explicit === 'sse') return 'sse';
	if (explicit === 'http' || explicit === 'streamable-http' || explicit === 'streamablehttp') {
		return 'streamable-http';
	}
	if (typeof entry.url === 'string' && entry.url.trim().length > 0) {
		return entry.url.toLowerCase().includes('/sse') ? 'sse' : 'streamable-http';
	}
	if (typeof entry.command === 'string' && entry.command.trim().length > 0) {
		return 'stdio';
	}
	return 'unknown';
}

const FLAG_OR_KEY_RE = /^(?:--?[A-Za-z0-9][A-Za-z0-9_.-]*|[A-Za-z_][A-Za-z0-9_]*)$/;

function extractArgSecret(arg: string): {
	isSecret: boolean;
	reason: string | null;
	keyHint: string | null;
	secretPart: string;
	isKeyValueSplit: boolean;
} {
	const trimmed = arg.trim();
	if (!trimmed || isEnvPlaceholder(trimmed)) {
		return { isSecret: false, reason: null, keyHint: null, secretPart: '', isKeyValueSplit: false };
	}

	const eqIdx = trimmed.indexOf('=');
	if (eqIdx > 0) {
		const left = trimmed.slice(0, eqIdx);
		const right = trimmed.slice(eqIdx + 1);
		if (FLAG_OR_KEY_RE.test(left) && !isEnvPlaceholder(right)) {
			const pat = detectSecretPattern(right);
			if (pat) {
				return {
					isSecret: true,
					reason: pat,
					keyHint: left.replace(/^-+/, ''),
					secretPart: right,
					isKeyValueSplit: true,
				};
			}
			if (EMBEDDED_PLACEHOLDER_RE.test(right)) {
				return { isSecret: false, reason: null, keyHint: null, secretPart: '', isKeyValueSplit: false };
			}
			if (
				isSecretEnvKeyName(left) &&
				right.length >= 8 &&
				!NON_SECRET_VALUE_RE.test(right)
			) {
				return {
					isSecret: true,
					reason: `hardcoded secret in arg ${left}`,
					keyHint: left.replace(/^-+/, ''),
					secretPart: right,
					isKeyValueSplit: true,
				};
			}
		}
	}

	const directPat = detectSecretPattern(trimmed);
	if (directPat) {
		return {
			isSecret: true,
			reason: directPat,
			keyHint: null,
			secretPart: trimmed,
			isKeyValueSplit: false,
		};
	}

	return { isSecret: false, reason: null, keyHint: null, secretPart: '', isKeyValueSplit: false };
}

function extractJsonErrorLine(rawJson: string, message: string): number | null {
	const lineMatch = message.match(/line\s+(\d+)/i);
	if (lineMatch) return Number.parseInt(lineMatch[1]!, 10);
	const posMatch = message.match(/position\s+(\d+)/i);
	if (posMatch) {
		const pos = Number.parseInt(posMatch[1]!, 10);
		if (Number.isFinite(pos) && pos >= 0) {
			return rawJson.slice(0, pos).split('\n').length;
		}
	}
	return null;
}

export function inspectMcpConfig(
	rawJson: string,
	options: { sourcePath?: string; label?: string; client?: McpClientKind } = {},
): McpInspectionResult {
	const sourcePath = options.sourcePath ?? '.mcp.json';
	const label = options.label ?? sourcePath;
	const client = options.client ?? detectClientKind(sourcePath || label);
	const cleaned = rawJson.replace(/^\uFEFF/, '');
	const issues: McpValidationIssue[] = [];

	const duplicates = findDuplicateServerKeys(cleaned);
	for (const dup of duplicates) {
		issues.push({
			severity: 'error',
			code: 'duplicate-server-key',
			serverName: dup.scope === 'servers' ? dup.key : null,
			field: dup.scope === 'servers' ? 'mcpServers' : dup.key,
			line: dup.line,
			message:
				dup.scope === 'servers'
					? `Duplicate MCP server key "${dup.key}" on line ${dup.line}. Earlier definition is overwritten by JSON.parse.`
					: `Duplicate root key "${dup.key}" on line ${dup.line}.`,
			maskedPreview: null,
		});
	}

	let parsed: unknown;
	try {
		parsed = parseJsonOrJsonc(cleaned);
	} catch (err) {
		const msg = err instanceof Error ? err.message : String(err);
		const line = extractJsonErrorLine(cleaned, msg);
		issues.push({
			severity: 'error',
			code: 'json-syntax-error',
			serverName: null,
			field: null,
			line,
			message: `Invalid JSON syntax: ${msg}`,
			maskedPreview: null,
		});
		return buildResult(label, sourcePath, client, null, [], issues, rawJson, false);
	}

	if (!isPlainObject(parsed)) {
		issues.push({
			severity: 'error',
			code: 'missing-servers-root',
			serverName: null,
			field: null,
			line: 1,
			message: 'Top-level MCP config must be a JSON object.',
			maskedPreview: null,
		});
		return buildResult(label, sourcePath, client, null, [], issues, rawJson, true);
	}

	let rootKey: 'mcpServers' | 'servers' | null = null;
	if ('mcpServers' in parsed) rootKey = 'mcpServers';
	else if ('servers' in parsed) rootKey = 'servers';

	if (!rootKey) {
		issues.push({
			severity: 'error',
			code: 'missing-servers-root',
			serverName: null,
			field: 'mcpServers',
			line: 1,
			message: 'Missing "mcpServers" (or "servers") object at the root of the config.',
			maskedPreview: null,
		});
		return buildResult(label, sourcePath, client, null, [], issues, rawJson, true);
	}

	const serversRaw = parsed[rootKey];
	if (!isPlainObject(serversRaw)) {
		issues.push({
			severity: 'error',
			code: 'invalid-servers-root',
			serverName: null,
			field: rootKey,
			line: null,
			message: `"${rootKey}" must be a JSON object mapping server names to server definitions.`,
			maskedPreview: null,
		});
		return buildResult(label, sourcePath, client, rootKey, [], issues, rawJson, true);
	}

	const servers: McpServerRecord[] = [];
	const serverNames = Object.keys(serversRaw).sort((a, b) => a.localeCompare(b));

	for (const name of serverNames) {
		const rawEntry = serversRaw[name];
		const serverIssuesBefore = issues.length;
		let serverSecretLeaks = 0;

		if (!isPlainObject(rawEntry)) {
			issues.push({
				severity: 'error',
				code: 'invalid-server-entry',
				serverName: name,
				field: null,
				line: null,
				message: `Server "${name}" must be a JSON object.`,
				maskedPreview: null,
			});
			servers.push({
				name,
				transport: 'unknown',
				command: null,
				url: null,
				args: [],
				envCount: 0,
				envKeys: [],
				envEntries: [],
				disabled: false,
				secretLeakCount: 0,
				issueCount: issues.length - serverIssuesBefore,
			});
			continue;
		}

		const transport = inferTransport(rawEntry);
		const command = typeof rawEntry.command === 'string' && rawEntry.command.trim() ? rawEntry.command.trim() : null;
		const url = typeof rawEntry.url === 'string' && rawEntry.url.trim() ? rawEntry.url.trim() : null;
		const disabled = rawEntry.disabled === true;

		if (transport === 'sse' || transport === 'streamable-http') {
			if (!url) {
				issues.push({
					severity: 'error',
					code: 'invalid-url',
					serverName: name,
					field: 'url',
					line: null,
					message: `Server "${name}" uses "${transport}" transport but is missing a "url" string.`,
					maskedPreview: null,
				});
			} else if (!isEnvPlaceholder(url) && !/^https?:\/\/\S+$/i.test(url)) {
				issues.push({
					severity: 'error',
					code: 'invalid-url',
					serverName: name,
					field: 'url',
					line: null,
					message: `Server "${name}" has an invalid remote URL "${url}". Expected http:// or https://.`,
					maskedPreview: null,
				});
			}
		} else if (!command) {
			issues.push({
				severity: 'error',
				code: 'missing-command',
				serverName: name,
				field: 'command',
				line: null,
				message: `Server "${name}" is missing a non-empty "command" field (and has no remote "url").`,
				maskedPreview: null,
			});
		}

		// Args validation + secret scan
		const args: string[] = [];
		if ('args' in rawEntry && rawEntry.args !== undefined) {
			if (!Array.isArray(rawEntry.args)) {
				issues.push({
					severity: 'error',
					code: 'invalid-args',
					serverName: name,
					field: 'args',
					line: null,
					message: `Server "${name}" has a non-array "args" field.`,
					maskedPreview: null,
				});
			} else {
				const rawArgs = rawEntry.args as unknown[];
				for (let idx = 0; idx < rawArgs.length; idx += 1) {
					const item = rawArgs[idx];
					if (typeof item !== 'string') {
						issues.push({
							severity: 'error',
							code: 'invalid-args',
							serverName: name,
							field: `args[${idx}]`,
							line: null,
							message: `Server "${name}" arg at index ${idx} must be a string.`,
							maskedPreview: null,
						});
						continue;
					}
					args.push(item);
					const argLeak = extractArgSecret(item);
					if (argLeak.isSecret) {
						serverSecretLeaks += 1;
						issues.push({
							severity: 'error',
							code: 'secret-leak-arg',
							serverName: name,
							field: `args[${idx}]`,
							line: null,
							message: `Server "${name}" args[${idx}] appears to contain a hardcoded ${argLeak.reason}.`,
							maskedPreview: maskSecretValue(argLeak.secretPart),
						});
					}
				}
			}
		}

		// Env validation + secret scan
		const envEntries: McpEnvEntry[] = [];
		if ('env' in rawEntry && rawEntry.env !== undefined) {
			if (!isPlainObject(rawEntry.env)) {
				issues.push({
					severity: 'error',
					code: 'invalid-env',
					serverName: name,
					field: 'env',
					line: null,
					message: `Server "${name}" has a non-object "env" field.`,
					maskedPreview: null,
				});
			} else {
				const keys = Object.keys(rawEntry.env).sort((a, b) => a.localeCompare(b));
				for (const envKey of keys) {
					const rawVal = rawEntry.env[envKey];
					if (typeof rawVal !== 'string') {
						issues.push({
							severity: 'warning',
							code: 'invalid-env',
							serverName: name,
							field: `env.${envKey}`,
							line: null,
							message: `Server "${name}" env.${envKey} should be a string.`,
							maskedPreview: null,
						});
						envEntries.push({
							key: envKey,
							isPlaceholder: false,
							isSecretRisk: false,
							maskedValue: String(rawVal),
						});
						continue;
					}
					const placeholder = isEnvPlaceholder(rawVal);
					const leak = isSecretEnvValue(envKey, rawVal);
					if (leak.isSecret) {
						serverSecretLeaks += 1;
						issues.push({
							severity: 'error',
							code: 'secret-leak-env',
							serverName: name,
							field: `env.${envKey}`,
							line: null,
							message: `Server "${name}" env.${envKey} contains a hardcoded secret (${leak.reason}). Replace with \${${sanitizeEnvPlaceholderName(envKey)}}.`,
							maskedPreview: maskSecretValue(rawVal),
						});
					}
					envEntries.push({
						key: envKey,
						isPlaceholder: placeholder,
						isSecretRisk: leak.isSecret,
						maskedValue: leak.isSecret ? maskSecretValue(rawVal) : rawVal,
					});
				}
			}
		}

		const duplicateCountForServer = duplicates.filter(
			(d) => d.scope === 'servers' && d.key === name,
		).length;

		servers.push({
			name,
			transport,
			command,
			url,
			args,
			envCount: envEntries.length,
			envKeys: envEntries.map((e) => e.key),
			envEntries,
			disabled,
			secretLeakCount: serverSecretLeaks,
			issueCount: issues.length - serverIssuesBefore + duplicateCountForServer,
		});
	}

	return buildResult(label, sourcePath, client, rootKey, servers, issues, rawJson, true);
}

function buildResult(
	label: string,
	sourcePath: string,
	client: McpClientKind,
	rootKey: 'mcpServers' | 'servers' | null,
	servers: readonly McpServerRecord[],
	issues: readonly McpValidationIssue[],
	rawJson: string,
	validJson: boolean,
): McpInspectionResult {
	let errorCount = 0;
	let warningCount = 0;
	let infoCount = 0;
	let secretLeakCount = 0;
	let duplicateKeyCount = 0;
	for (const issue of issues) {
		if (issue.severity === 'error') errorCount += 1;
		else if (issue.severity === 'warning') warningCount += 1;
		else infoCount += 1;
		if (issue.code === 'secret-leak-env' || issue.code === 'secret-leak-arg') secretLeakCount += 1;
		if (issue.code === 'duplicate-server-key') duplicateKeyCount += 1;
	}
	const totalEnvKeys = servers.reduce((acc, s) => acc + s.envCount, 0);

	return {
		label,
		sourcePath,
		client,
		rootKey,
		servers,
		issues,
		summary: {
			serverCount: servers.length,
			errorCount,
			warningCount,
			infoCount,
			secretLeakCount,
			duplicateKeyCount,
			totalEnvKeys,
			validJson,
		},
		rawJson,
	};
}

function redactServerDefinition(
	serverName: string,
	entry: Record<string, unknown>,
	templateAllEnv: boolean,
): { value: Record<string, unknown>; redactedEnvCount: number; redactedArgCount: number } {
	const clone: Record<string, unknown> = { ...entry };
	let redactedEnvCount = 0;
	let redactedArgCount = 0;

	if (isPlainObject(entry.env)) {
		const newEnv: Record<string, unknown> = {};
		for (const key of Object.keys(entry.env)) {
			const val = entry.env[key];
			if (typeof val === 'string') {
				const placeholder = `\${${sanitizeEnvPlaceholderName(key)}}`;
				if (templateAllEnv) {
					if (val !== placeholder) redactedEnvCount += 1;
					newEnv[key] = placeholder;
				} else if (isSecretEnvValue(key, val).isSecret) {
					redactedEnvCount += 1;
					newEnv[key] = placeholder;
				} else {
					newEnv[key] = val;
				}
			} else {
				newEnv[key] = val;
			}
		}
		clone.env = newEnv;
	}

	if (Array.isArray(entry.args)) {
		let secretIdx = 0;
		const rawArgs = entry.args as unknown[];
		clone.args = rawArgs.map((arg): unknown => {
			if (typeof arg !== 'string') return arg;
			const hit = extractArgSecret(arg);
			if (!hit.isSecret) return arg;
			redactedArgCount += 1;
			secretIdx += 1;
			const placeholderName = hit.keyHint
				? sanitizeEnvPlaceholderName(hit.keyHint)
				: sanitizeEnvPlaceholderName(`${serverName}_SECRET_${secretIdx}`);
			if (hit.isKeyValueSplit) {
				const eqIdx = arg.indexOf('=');
				return `${arg.slice(0, eqIdx)}=\${${placeholderName}}`;
			}
			const urlMatch = arg.match(CREDENTIAL_URL_CAPTURE_RE);
			if (urlMatch) {
				return `${urlMatch[1]}:\${${placeholderName}}@${urlMatch[3]!.slice(1)}`;
			}
			return `\${${placeholderName}}`;
		});
	}

	return { value: clone, redactedEnvCount, redactedArgCount };
}

/**
 * Free 1-click "Copy Redacted Safe Config": replaces secret env values with ${ENV_VAR}
 * placeholders and redacts hardcoded secret args while preserving structure.
 */
export function buildRedactedConfigJson(
	rawJson: string,
	options: { templateAllEnv?: boolean } = {},
): RedactedConfigResult {
	const cleaned = rawJson.replace(/^\uFEFF/, '');
	let parsed: unknown;
	try {
		parsed = parseJsonOrJsonc(cleaned);
	} catch (err) {
		return {
			ok: false,
			redactedJson: '',
			redactedEnvCount: 0,
			redactedArgCount: 0,
			error: err instanceof Error ? err.message : String(err),
		};
	}

	if (!isPlainObject(parsed)) {
		return {
			ok: false,
			redactedJson: '',
			redactedEnvCount: 0,
			redactedArgCount: 0,
			error: 'Top-level JSON must be an object.',
		};
	}

	const rootKey = 'mcpServers' in parsed ? 'mcpServers' : 'servers' in parsed ? 'servers' : null;
	if (!rootKey || !isPlainObject(parsed[rootKey])) {
		return {
			ok: false,
			redactedJson: '',
			redactedEnvCount: 0,
			redactedArgCount: 0,
			error: 'Missing "mcpServers" or "servers" object.',
		};
	}

	const outRoot: Record<string, unknown> = { ...parsed };
	const outServers: Record<string, unknown> = {};
	const srcServers = parsed[rootKey];
	let redactedEnvCount = 0;
	let redactedArgCount = 0;

	for (const serverName of Object.keys(srcServers)) {
		const rawEntry = srcServers[serverName];
		if (!isPlainObject(rawEntry)) {
			outServers[serverName] = rawEntry;
			continue;
		}
		const red = redactServerDefinition(serverName, rawEntry, options.templateAllEnv === true);
		outServers[serverName] = red.value;
		redactedEnvCount += red.redactedEnvCount;
		redactedArgCount += red.redactedArgCount;
	}

	outRoot[rootKey] = outServers;
	return {
		ok: true,
		redactedJson: `${JSON.stringify(outRoot, null, 2)}\n`,
		redactedEnvCount,
		redactedArgCount,
		error: null,
	};
}

/**
 * Pro: Side-by-side multi-config cross-client diff (e.g. Claude Desktop vs Cursor vs Project .mcp.json).
 */
export function diffMcpConfigs(
	left: McpInspectionResult,
	right: McpInspectionResult,
): McpConfigDiff {
	const leftMap = new Map<string, McpServerRecord>();
	for (const s of left.servers) leftMap.set(s.name, s);
	const rightMap = new Map<string, McpServerRecord>();
	for (const s of right.servers) rightMap.set(s.name, s);

	const allNames = [...new Set([...leftMap.keys(), ...rightMap.keys()])].sort((a, b) =>
		a.localeCompare(b),
	);

	let addedCount = 0;
	let removedCount = 0;
	let modifiedCount = 0;
	let unchangedCount = 0;
	const entries: McpServerDiffEntry[] = [];

	for (const name of allNames) {
		const l = leftMap.get(name) ?? null;
		const r = rightMap.get(name) ?? null;

		if (!l && r) {
			addedCount += 1;
			entries.push({
				name,
				status: 'added',
				left: null,
				right: r,
				fieldDiffs: [],
				envKeysAdded: [...r.envKeys],
				envKeysRemoved: [],
				envKeysChanged: [],
			});
			continue;
		}

		if (l && !r) {
			removedCount += 1;
			entries.push({
				name,
				status: 'removed',
				left: l,
				right: null,
				fieldDiffs: [],
				envKeysAdded: [],
				envKeysRemoved: [...l.envKeys],
				envKeysChanged: [],
			});
			continue;
		}

		if (!l || !r) continue;

		const fieldDiffs: McpServerFieldDiff[] = [];
		if (l.transport !== r.transport) {
			fieldDiffs.push({ field: 'transport', leftSummary: l.transport, rightSummary: r.transport });
		}
		if ((l.command ?? '') !== (r.command ?? '')) {
			fieldDiffs.push({
				field: 'command',
				leftSummary: l.command ?? '(none)',
				rightSummary: r.command ?? '(none)',
			});
		}
		if ((l.url ?? '') !== (r.url ?? '')) {
			fieldDiffs.push({
				field: 'url',
				leftSummary: l.url ?? '(none)',
				rightSummary: r.url ?? '(none)',
			});
		}
		if (JSON.stringify(l.args) !== JSON.stringify(r.args)) {
			fieldDiffs.push({
				field: 'args',
				leftSummary: l.args.map((a) => (extractArgSecret(a).isSecret ? '[REDACTED]' : a)).join(' ') || '(none)',
				rightSummary: r.args.map((a) => (extractArgSecret(a).isSecret ? '[REDACTED]' : a)).join(' ') || '(none)',
			});
		}
		if (l.disabled !== r.disabled) {
			fieldDiffs.push({
				field: 'disabled',
				leftSummary: String(l.disabled),
				rightSummary: String(r.disabled),
			});
		}

		const lEnvMap = new Map(l.envEntries.map((e) => [e.key, e]));
		const rEnvMap = new Map(r.envEntries.map((e) => [e.key, e]));
		const envKeysAdded: string[] = [];
		const envKeysRemoved: string[] = [];
		const envKeysChanged: string[] = [];

		for (const key of rEnvMap.keys()) {
			if (!lEnvMap.has(key)) envKeysAdded.push(key);
		}
		for (const key of lEnvMap.keys()) {
			if (!rEnvMap.has(key)) envKeysRemoved.push(key);
			else {
				const le = lEnvMap.get(key)!;
				const re = rEnvMap.get(key)!;
				if (
					le.isPlaceholder !== re.isPlaceholder ||
					le.isSecretRisk !== re.isSecretRisk ||
					le.maskedValue !== re.maskedValue
				) {
					envKeysChanged.push(key);
				}
			}
		}

		if (envKeysAdded.length > 0 || envKeysRemoved.length > 0 || envKeysChanged.length > 0) {
			fieldDiffs.push({
				field: 'env',
				leftSummary: `${l.envCount} keys (${l.envKeys.join(', ') || 'none'})`,
				rightSummary: `${r.envCount} keys (${r.envKeys.join(', ') || 'none'})`,
			});
		}

		if (fieldDiffs.length > 0) {
			modifiedCount += 1;
			entries.push({
				name,
				status: 'modified',
				left: l,
				right: r,
				fieldDiffs,
				envKeysAdded,
				envKeysRemoved,
				envKeysChanged,
			});
		} else {
			unchangedCount += 1;
			entries.push({
				name,
				status: 'unchanged',
				left: l,
				right: r,
				fieldDiffs: [],
				envKeysAdded: [],
				envKeysRemoved: [],
				envKeysChanged: [],
			});
		}
	}

	return {
		leftLabel: left.label,
		rightLabel: right.label,
		leftClient: left.client,
		rightClient: right.client,
		addedCount,
		removedCount,
		modifiedCount,
		unchangedCount,
		leftSecretLeaks: left.summary.secretLeakCount,
		rightSecretLeaks: right.summary.secretLeakCount,
		secretLeakDelta: right.summary.secretLeakCount - left.summary.secretLeakCount,
		entries,
	};
}

/**
 * Replaces content between managed block markers while preserving user content outside
 * and preserving CRLF (\r\n) or LF (\n) line endings.
 */
export function upsertManagedBlock(existing: string, blockContent: string): string {
	const eol = detectEol(existing);
	const lfExisting = existing.replace(/\r\n/g, '\n');
	const lfBlock = blockContent.replace(/\r\n/g, '\n').trim();
	const wrapped = `${MANAGED_BLOCK_START}\n${lfBlock}\n${MANAGED_BLOCK_END}`;

	const startIdx = lfExisting.indexOf(MANAGED_BLOCK_START);
	const endIdx = lfExisting.indexOf(MANAGED_BLOCK_END);

	let merged: string;
	if (startIdx !== -1 && endIdx !== -1 && endIdx > startIdx) {
		const before = lfExisting.slice(0, startIdx);
		const after = lfExisting.slice(endIdx + MANAGED_BLOCK_END.length);
		merged = `${before}${wrapped}${after}`;
	} else if (lfExisting.trim().length === 0) {
		merged = `${wrapped}\n`;
	} else {
		const suffix = lfExisting.endsWith('\n') ? '\n' : '\n\n';
		merged = `${lfExisting}${suffix}${wrapped}\n`;
	}

	return normalizeEol(merged, eol);
}

function escapeMdCell(value: string): string {
	return value.replace(/\|/g, '\\|').replace(/\r?\n/g, ' ');
}

export function renderInventoryManagedBlock(
	configs: readonly McpInspectionResult[],
	generatedAt: string,
): string {
	const totalServers = configs.reduce((acc, c) => acc + c.summary.serverCount, 0);
	const totalLeaks = configs.reduce((acc, c) => acc + c.summary.secretLeakCount, 0);
	const totalErrors = configs.reduce((acc, c) => acc + c.summary.errorCount, 0);

	const lines: string[] = [
		`## MCP server inventory`,
		'',
		`- Generated: \`${generatedAt}\``,
		`- Configs inspected: ${configs.length}`,
		`- Total server entries: ${totalServers}`,
		`- Validation errors: ${totalErrors}`,
		`- Hardcoded secret leaks: ${totalLeaks}`,
		'',
		'| Config | Client | Server | Transport | Command / URL | Env keys | Issues |',
		'| --- | --- | --- | --- | --- | ---: | ---: |',
	];

	for (const cfg of configs) {
		for (const srv of cfg.servers) {
			const endpoint = srv.command
				? `${srv.command}${srv.args.length > 0 ? ` (${srv.args.length} args)` : ''}`
				: (srv.url ?? '(missing)');
			lines.push(
				`| ${escapeMdCell(cfg.label)} | ${cfg.client} | ${escapeMdCell(srv.name)} | ${srv.transport} | ${escapeMdCell(endpoint)} | ${srv.envCount} | ${srv.issueCount} |`,
			);
		}
	}

	if (totalServers === 0) {
		lines.push('| (none) | - | - | - | - | 0 | 0 |');
	}

	return lines.join('\n');
}

export function renderInventoryNote(
	existing: string | null,
	configs: readonly McpInspectionResult[],
	generatedAt: string,
): string {
	const block = renderInventoryManagedBlock(configs, generatedAt);
	if (existing !== null && existing.trim().length > 0) {
		return upsertManagedBlock(existing, block);
	}
	const uniqueServers = new Set<string>();
	const clients = new Set<string>();
	let secretLeaks = 0;
	let issues = 0;
	for (const cfg of configs) {
		clients.add(cfg.client);
		secretLeaks += cfg.summary.secretLeakCount;
		issues += cfg.summary.errorCount + cfg.summary.warningCount;
		for (const srv of cfg.servers) uniqueServers.add(srv.name);
	}
	const header = [
		'---',
		'type: mcp-inventory',
		`mcp_server_count: ${uniqueServers.size}`,
		`mcp_config_count: ${configs.length}`,
		`mcp_clients: [${[...clients].sort().join(', ')}]`,
		`mcp_secret_leaks: ${secretLeaks}`,
		`mcp_issues: ${issues}`,
		`updated: "${generatedAt}"`,
		'---',
		'',
		'# MCP Server Inventory',
		'',
		'Notes you add outside the managed block are preserved on every update.',
		'',
	].join('\n');
	return upsertManagedBlock(header, block);
}

export function renderServerCatalogNote(
	server: McpServerRecord,
	clients: readonly string[],
	issues: readonly McpValidationIssue[],
	existing: string | null,
	generatedAt: string,
): string {
	const status = server.secretLeakCount > 0 ? 'secret-leak' : server.issueCount > 0 ? 'needs-fix' : 'healthy';
	const safeArgs = server.args.map((a) => (extractArgSecret(a).isSecret ? '[REDACTED]' : a));
	const blockLines: string[] = [
		`## Configuration summary`,
		'',
		`- Transport: \`${server.transport}\``,
		`- Command: \`${server.command ?? '(none)'}\``,
		...(server.url ? [`- URL: \`${server.url}\``] : []),
		`- Args: ${safeArgs.length > 0 ? safeArgs.map((a) => `\`${a}\``).join(' ') : '(none)'}`,
		`- Env keys (${server.envCount}): ${server.envKeys.length > 0 ? server.envKeys.map((k) => `\`${k}\``).join(', ') : '(none)'}`,
		`- Clients: ${clients.join(', ')}`,
		`- Status: **${status}**`,
		`- Updated: \`${generatedAt}\``,
	];

	if (issues.length > 0) {
		blockLines.push('', '### Findings', '');
		for (const issue of issues) {
			blockLines.push(`- [${issue.severity.toUpperCase()}] \`${issue.code}\`: ${issue.message}`);
		}
	}

	const block = blockLines.join('\n');
	if (existing !== null && existing.trim().length > 0) {
		return upsertManagedBlock(existing, block);
	}

	const escapedCmd = (server.command ?? server.url ?? '').replace(/"/g, '\\"');
	const header = [
		'---',
		'type: mcp-server',
		`mcp_server: "${server.name.replace(/"/g, '\\"')}"`,
		`mcp_transport: "${server.transport}"`,
		`mcp_command: "${escapedCmd}"`,
		`mcp_env_count: ${server.envCount}`,
		`mcp_clients: [${[...new Set(clients)].sort().join(', ')}]`,
		`mcp_secret_leaks: ${server.secretLeakCount}`,
		`mcp_status: "${status}"`,
		`updated: "${generatedAt}"`,
		'---',
		'',
		`# ${server.name}`,
		'',
	].join('\n');

	return upsertManagedBlock(header, block);
}

/**
 * Generates a valid Obsidian Bases (.base) YAML catalog view over the MCP server catalog folder.
 */
export function renderBasesCatalogFile(serversFolder: string): string {
	const folder = normalizeFolderPath(serversFolder) || 'MCP-Inventory/Servers';
	return [
		'filters:',
		'  and:',
		`    - file.inFolder("${folder}")`,
		'    - type == "mcp-server"',
		'properties:',
		'  mcp_server:',
		'    displayName: Server',
		'  mcp_transport:',
		'    displayName: Transport',
		'  mcp_command:',
		'    displayName: Command / URL',
		'  mcp_env_count:',
		'    displayName: Env keys',
		'  mcp_clients:',
		'    displayName: Clients',
		'  mcp_secret_leaks:',
		'    displayName: Secret leaks',
		'  mcp_status:',
		'    displayName: Status',
		'views:',
		'  - type: table',
		'    name: MCP Servers',
		'    order:',
		'      - file.name',
		'      - mcp_transport',
		'      - mcp_command',
		'      - mcp_env_count',
		'      - mcp_clients',
		'      - mcp_secret_leaks',
		'      - mcp_status',
		'',
	].join('\n');
}

/**
 * Pro: Merge two or more MCP configs into a single redacted or templated JSON config.
 */
export function mergeMcpConfigs(
	configs: readonly McpInspectionResult[],
	options: {
		strategy?: MergeStrategy;
		mode?: ExportMode;
		rootKey?: 'mcpServers' | 'servers';
	} = {},
): MergedConfigResult {
	const strategy = options.strategy ?? 'prefer-right';
	const mode = options.mode ?? 'redacted';
	const rootKey = options.rootKey ?? 'mcpServers';
	const templateAllEnv = mode === 'templated';

	const outServers: Record<string, Record<string, unknown>> = {};
	const warnings: string[] = [];
	let conflictsResolved = 0;
	let redactedEnvCount = 0;
	let redactedArgCount = 0;

	for (const cfg of configs) {
		let parsed: unknown;
		try {
			parsed = parseJsonOrJsonc(cfg.rawJson.replace(/^\uFEFF/, ''));
		} catch {
			warnings.push(`Skipped "${cfg.label}": invalid JSON.`);
			continue;
		}
		if (!isPlainObject(parsed)) continue;
		const srcKey = 'mcpServers' in parsed ? 'mcpServers' : 'servers' in parsed ? 'servers' : null;
		if (!srcKey || !isPlainObject(parsed[srcKey])) continue;
		const srcServers = parsed[srcKey];

		for (const name of Object.keys(srcServers).sort((a, b) => a.localeCompare(b))) {
			const rawEntry = srcServers[name];
			if (!isPlainObject(rawEntry)) continue;
			const red = redactServerDefinition(name, rawEntry, templateAllEnv);
			redactedEnvCount += red.redactedEnvCount;
			redactedArgCount += red.redactedArgCount;

			if (!(name in outServers)) {
				outServers[name] = red.value;
				continue;
			}

			conflictsResolved += 1;
			if (strategy === 'prefer-left') {
				continue;
			}
			if (strategy === 'prefer-right') {
				outServers[name] = red.value;
				continue;
			}
			// union-rename
			const suffix = slugifyName(cfg.client, 'alt');
			let candidate = `${name}-${suffix}`;
			let counter = 2;
			while (candidate in outServers) {
				candidate = `${name}-${suffix}-${counter}`;
				counter += 1;
			}
			outServers[candidate] = red.value;
		}
	}

	const sortedServers: Record<string, Record<string, unknown>> = {};
	for (const key of Object.keys(outServers).sort((a, b) => a.localeCompare(b))) {
		sortedServers[key] = outServers[key]!;
	}

	const payload = { [rootKey]: sortedServers };
	return {
		ok: true,
		mergedJson: `${JSON.stringify(payload, null, 2)}\n`,
		totalServers: Object.keys(sortedServers).length,
		conflictsResolved,
		redactedEnvCount,
		redactedArgCount,
		warnings,
	};
}

/**
 * Pro: Export compliance audit report as Markdown (zero raw secrets).
 */
export function exportComplianceAuditMarkdown(
	configs: readonly McpInspectionResult[],
	diff: McpConfigDiff | null,
	generatedAt: string,
): string {
	const totalServers = configs.reduce((acc, c) => acc + c.summary.serverCount, 0);
	const totalErrors = configs.reduce((acc, c) => acc + c.summary.errorCount, 0);
	const totalWarnings = configs.reduce((acc, c) => acc + c.summary.warningCount, 0);
	const totalSecretLeaks = configs.reduce((acc, c) => acc + c.summary.secretLeakCount, 0);

	const lines: string[] = [
		'# MCP Compliance Audit Report',
		'',
		`- Generated: \`${generatedAt}\``,
		`- Configs audited: ${configs.length}`,
		`- Total servers: ${totalServers}`,
		`- Errors: ${totalErrors}`,
		`- Warnings: ${totalWarnings}`,
		`- Secret leaks detected: ${totalSecretLeaks}`,
		`- Compliance status: **${totalErrors === 0 && totalSecretLeaks === 0 ? 'PASS' : 'FAIL'}**`,
		'',
		'## Config summary',
		'',
		'| Config | Client | Servers | Errors | Warnings | Secret leaks |',
		'| --- | --- | ---: | ---: | ---: | ---: |',
	];

	for (const cfg of configs) {
		lines.push(
			`| ${escapeMdCell(cfg.label)} | ${cfg.client} | ${cfg.summary.serverCount} | ${cfg.summary.errorCount} | ${cfg.summary.warningCount} | ${cfg.summary.secretLeakCount} |`,
		);
	}

	lines.push('', '## Findings', '');
	let findingCount = 0;
	for (const cfg of configs) {
		for (const issue of cfg.issues) {
			findingCount += 1;
			const target = issue.serverName ? `${cfg.label} / ${issue.serverName}` : cfg.label;
			const preview = issue.maskedPreview ? ` (masked: \`${issue.maskedPreview}\`)` : '';
			lines.push(
				`- [${issue.severity.toUpperCase()}] **${target}** \`${issue.code}\`: ${issue.message}${preview}`,
			);
		}
	}
	if (findingCount === 0) {
		lines.push('- No schema errors or secret leaks found.');
	}

	if (diff) {
		lines.push(
			'',
			'## Cross-client diff summary',
			'',
			`- Left: \`${diff.leftLabel}\` (${diff.leftClient})`,
			`- Right: \`${diff.rightLabel}\` (${diff.rightClient})`,
			`- Added: ${diff.addedCount}, Removed: ${diff.removedCount}, Modified: ${diff.modifiedCount}, Unchanged: ${diff.unchangedCount}`,
			`- Secret leak delta: ${diff.secretLeakDelta >= 0 ? `+${diff.secretLeakDelta}` : String(diff.secretLeakDelta)}`,
		);
	}

	return `${lines.join('\n')}\n`;
}

/**
 * Pro: Export compliance audit report as JSON (zero raw secrets).
 */
export function exportComplianceAuditJson(
	configs: readonly McpInspectionResult[],
	diff: McpConfigDiff | null,
	generatedAt: string,
): string {
	const totalErrors = configs.reduce((acc, c) => acc + c.summary.errorCount, 0);
	const totalSecretLeaks = configs.reduce((acc, c) => acc + c.summary.secretLeakCount, 0);

	const payload = {
		generatedAt,
		status: totalErrors === 0 && totalSecretLeaks === 0 ? 'PASS' : 'FAIL',
		totals: {
			configs: configs.length,
			servers: configs.reduce((acc, c) => acc + c.summary.serverCount, 0),
			errors: totalErrors,
			warnings: configs.reduce((acc, c) => acc + c.summary.warningCount, 0),
			secretLeaks: totalSecretLeaks,
		},
		configs: configs.map((c) => ({
			label: c.label,
			sourcePath: c.sourcePath,
			client: c.client,
			summary: c.summary,
			servers: c.servers.map((s) => ({
				name: s.name,
				transport: s.transport,
				command: s.command,
				url: s.url,
				envCount: s.envCount,
				envKeys: s.envKeys,
				disabled: s.disabled,
				secretLeakCount: s.secretLeakCount,
				issueCount: s.issueCount,
			})),
			issues: c.issues,
		})),
		diff: diff
			? {
					leftLabel: diff.leftLabel,
					rightLabel: diff.rightLabel,
					addedCount: diff.addedCount,
					removedCount: diff.removedCount,
					modifiedCount: diff.modifiedCount,
					unchangedCount: diff.unchangedCount,
					secretLeakDelta: diff.secretLeakDelta,
				}
			: null,
	};

	return `${JSON.stringify(payload, null, 2)}\n`;
}

// --- Golden Spec Vector Evaluator ---

export interface McpInspectorSpecInput {
	readonly rawJson?: string;
	readonly sourcePath?: string;
	readonly markdownNote?: string;
	readonly rightJson?: string;
	readonly rightPath?: string;
	readonly existingInventoryNote?: string;
	readonly mergeStrategy?: MergeStrategy;
	readonly mergeMode?: ExportMode;
	readonly generateAudit?: boolean;
}

export interface McpInspectorSpecOutput {
	readonly snippetCount?: number;
	readonly serverCount: number;
	readonly client: McpClientKind;
	readonly transports: readonly McpTransport[];
	readonly totalEnvKeys: number;
	readonly errorCount: number;
	readonly duplicateKeyCount: number;
	readonly secretLeakCount: number;
	readonly validJson: boolean;
	readonly redactedOk: boolean;
	readonly redactedEnvCount: number;
	readonly redactedArgCount: number;
	readonly redactedContainsPlaceholder: boolean;
	readonly diffAdded?: number;
	readonly diffRemoved?: number;
	readonly diffModified?: number;
	readonly diffUnchanged?: number;
	readonly inventoryEol?: '\r\n' | '\n';
	readonly inventoryPreservesUserNote?: boolean;
	readonly basesContainsFilter?: boolean;
	readonly mergedServerCount?: number;
	readonly auditJsonValid?: boolean;
	readonly auditHasNoRawSecret?: boolean;
}

export function evaluateMcpInspectorForSpec(input: McpInspectorSpecInput): McpInspectorSpecOutput {
	let rawJson = input.rawJson ?? '';
	let snippetCount: number | undefined;
	if (input.markdownNote !== undefined) {
		const snippets = extractMcpJsonSnippetsFromMarkdown(
			input.markdownNote,
			input.sourcePath ?? 'Notes/MCP-Setup.md',
		);
		snippetCount = snippets.length;
		if (!rawJson && snippets.length > 0) {
			rawJson = snippets[0]!.rawJson;
		}
	}

	const left = inspectMcpConfig(rawJson, {
		sourcePath: input.sourcePath ?? '.mcp.json',
	});
	const redacted = buildRedactedConfigJson(rawJson);

	const out: Record<string, unknown> = {
		serverCount: left.summary.serverCount,
		client: left.client,
		transports: left.servers.map((s) => s.transport),
		totalEnvKeys: left.summary.totalEnvKeys,
		errorCount: left.summary.errorCount,
		duplicateKeyCount: left.summary.duplicateKeyCount,
		secretLeakCount: left.summary.secretLeakCount,
		validJson: left.summary.validJson,
		redactedOk: redacted.ok,
		redactedEnvCount: redacted.redactedEnvCount,
		redactedArgCount: redacted.redactedArgCount,
		redactedContainsPlaceholder: /\$\{[A-Z0-9_]+\}/.test(redacted.redactedJson),
	};

	if (snippetCount !== undefined) {
		out.snippetCount = snippetCount;
	}

	let right: McpInspectionResult | null = null;
	let diff: McpConfigDiff | null = null;
	if (input.rightJson !== undefined) {
		right = inspectMcpConfig(input.rightJson, {
			sourcePath: input.rightPath ?? '.cursor/mcp.json',
		});
		diff = diffMcpConfigs(left, right);
		out.diffAdded = diff.addedCount;
		out.diffRemoved = diff.removedCount;
		out.diffModified = diff.modifiedCount;
		out.diffUnchanged = diff.unchangedCount;
	}

	if (input.existingInventoryNote !== undefined) {
		const updated = renderInventoryNote(
			input.existingInventoryNote,
			right ? [left, right] : [left],
			'2026-11-27T09:00:00.000Z',
		);
		const bases = renderBasesCatalogFile('MCP-Inventory/Servers');
		out.inventoryEol = detectEol(updated);
		out.inventoryPreservesUserNote = updated.includes('My custom team notes.');
		out.basesContainsFilter =
			bases.includes('file.inFolder("MCP-Inventory/Servers")') &&
			bases.includes('type == "mcp-server"');
	}

	if (input.mergeStrategy || input.mergeMode || input.generateAudit) {
		const list = right ? [left, right] : [left];
		const merged = mergeMcpConfigs(list, {
			strategy: input.mergeStrategy ?? 'prefer-right',
			mode: input.mergeMode ?? 'redacted',
		});
		const auditMd = exportComplianceAuditMarkdown(list, diff, '2026-11-27T09:00:00.000Z');
		const auditJson = exportComplianceAuditJson(list, diff, '2026-11-27T09:00:00.000Z');
		let jsonOk = false;
		try {
			JSON.parse(auditJson);
			jsonOk = true;
		} catch {
			jsonOk = false;
		}
		out.mergedServerCount = merged.totalServers;
		out.auditJsonValid = jsonOk;
		const sampleSecret = 'sk-ant-' + 'api03-secretvalue1234567890';
		out.auditHasNoRawSecret =
			!auditMd.includes(sampleSecret) &&
			!auditJson.includes(sampleSecret) &&
			!merged.mergedJson.includes(sampleSecret);
	}

	return out as unknown as McpInspectorSpecOutput;
}
