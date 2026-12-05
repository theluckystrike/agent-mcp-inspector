import { existsSync, readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';
import {
	buildRedactedConfigJson,
	detectClientKind,
	detectEol,
	diffMcpConfigs,
	evaluateMcpInspectorForSpec,
	exportComplianceAuditJson,
	exportComplianceAuditMarkdown,
	extractMcpJsonSnippetsFromMarkdown,
	findDuplicateServerKeys,
	inspectMcpConfig,
	MANAGED_BLOCK_END,
	MANAGED_BLOCK_START,
	maskArgForDisplay,
	mergeMcpConfigs,
	renderBasesCatalogFile,
	renderInventoryNote,
	renderServerCatalogNote,
	stripJsonCommentsAndTrailingCommas,
	upsertManagedBlock,
} from '../src/mcp-inspector-core';

describe('mcp-inspector-core', () => {
	it('detects client kinds from standard MCP config paths', () => {
		expect(detectClientKind('claude_desktop_config.json')).toBe('claude-desktop');
		expect(detectClientKind('.cursor/mcp.json')).toBe('cursor');
		expect(detectClientKind('.mcp.json')).toBe('project-mcp');
		expect(detectClientKind('Docs/Setup.md')).toBe('vault-snippet');
		expect(detectClientKind('custom.json')).toBe('generic');
	});

	it('parses stdio, sse, and streamable-http servers with env counts', () => {
		const raw = JSON.stringify({
			mcpServers: {
				filesystem: {
					command: 'npx',
					args: ['-y', '@modelcontextprotocol/server-filesystem', '/tmp'],
					env: { DEBUG: 'false', ROOT: '/tmp' },
				},
				docs: {
					url: 'https://example.com/sse',
				},
				linear: {
					type: 'streamable-http',
					url: 'https://mcp.linear.app/mcp',
				},
			},
		});

		const res = inspectMcpConfig(raw, { sourcePath: '.mcp.json' });
		expect(res.summary.validJson).toBe(true);
		expect(res.summary.serverCount).toBe(3);
		expect(res.summary.errorCount).toBe(0);
		expect(res.summary.totalEnvKeys).toBe(2);

		const byName = new Map(res.servers.map((s) => [s.name, s]));
		expect(byName.get('filesystem')?.transport).toBe('stdio');
		expect(byName.get('filesystem')?.envCount).toBe(2);
		expect(byName.get('docs')?.transport).toBe('sse');
		expect(byName.get('linear')?.transport).toBe('streamable-http');
	});

	it('extracts fenced JSON MCP snippets from Markdown notes while ignoring non-MCP blocks', () => {
		const md = [
			'# Notes',
			'',
			'```json',
			'{ "hello": "world" }',
			'```',
			'',
			'```json',
			'{',
			'  "mcpServers": {',
			'    "memory": { "command": "npx", "args": ["-y", "server-memory"] }',
			'  }',
			'}',
			'```',
		].join('\n');

		const snippets = extractMcpJsonSnippetsFromMarkdown(md, 'Notes/Agent.md');
		expect(snippets).toHaveLength(1);
		expect(snippets[0]?.lineStart).toBe(7);
		expect(snippets[0]?.label).toBe('Notes/Agent.md#L7');
	});

	it('detects duplicate server keys before JSON.parse collapses them', () => {
		const raw = `{
  "mcpServers": {
    "github": { "command": "npx", "args": ["-y", "a"] },
    "github": { "command": "npx", "args": ["-y", "b"] }
  }
}`;
		const dups = findDuplicateServerKeys(raw);
		expect(dups).toHaveLength(1);
		expect(dups[0]?.key).toBe('github');
		expect(dups[0]?.line).toBe(4);

		const inspected = inspectMcpConfig(raw);
		expect(inspected.summary.duplicateKeyCount).toBe(1);
		expect(inspected.issues.some((i) => i.code === 'duplicate-server-key')).toBe(true);
	});

	it('flags invalid JSON syntax and missing command/url schema issues', () => {
		const badSyntax = inspectMcpConfig('{ "mcpServers": {');
		expect(badSyntax.summary.validJson).toBe(false);
		expect(badSyntax.issues[0]?.code).toBe('json-syntax-error');

		const missingCmd = inspectMcpConfig(
			JSON.stringify({
				mcpServers: {
					broken: { args: ['--flag'] },
					badArgs: { command: 'node', args: 'not-an-array' },
					badUrl: { type: 'sse', url: 'ftp://invalid.example' },
				},
			}),
		);
		const codes = missingCmd.issues.map((i) => i.code);
		expect(codes).toContain('missing-command');
		expect(codes).toContain('invalid-args');
		expect(codes).toContain('invalid-url');
	});

	it('detects hardcoded secret leaks in env and args and redacts them to ${ENV_VAR}', () => {
		const fakeGhp = 'ghp_' + '1234567890abcdefghij1234567890abcd';
		const fakeSk = 'sk-ant-' + 'api03-secretvalue1234567890';
		const raw = JSON.stringify({
			mcpServers: {
				github: {
					command: 'npx',
					args: [
						'-y',
						'@modelcontextprotocol/server-github',
						`--token=${fakeGhp}`,
					],
					env: {
						OPENAI_API_KEY: fakeSk,
						EXISTING_PLACEHOLDER: '${EXISTING_PLACEHOLDER}',
						LOG_LEVEL: 'info',
					},
				},
			},
		});

		const inspected = inspectMcpConfig(raw);
		expect(inspected.summary.secretLeakCount).toBe(2);
		expect(inspected.issues.map((i) => i.code)).toEqual(
			expect.arrayContaining(['secret-leak-env', 'secret-leak-arg']),
		);

		const redacted = buildRedactedConfigJson(raw);
		expect(redacted.ok).toBe(true);
		expect(redacted.redactedEnvCount).toBe(1);
		expect(redacted.redactedArgCount).toBe(1);
		expect(redacted.redactedJson).toContain('"OPENAI_API_KEY": "${OPENAI_API_KEY}"');
		expect(redacted.redactedJson).toContain('--token=${TOKEN}');
		expect(redacted.redactedJson).toContain('"LOG_LEVEL": "info"');
		expect(redacted.redactedJson).not.toContain(fakeSk);
		expect(redacted.redactedJson).not.toContain(fakeGhp);
	});

	it('diffs two client configs side-by-side with field diffs and secret leak delta', () => {
		const claude = inspectMcpConfig(
			JSON.stringify({
				mcpServers: {
					fs: { command: 'npx', args: ['-y', 'fs', '/a'] },
					gh: {
						command: 'npx',
						env: { GITHUB_TOKEN: 'ghp_' + '1234567890abcdefghij1234567890abcd' },
					},
					onlyClaude: { command: 'node', args: ['a.js'] },
				},
			}),
			{ sourcePath: 'claude_desktop_config.json' },
		);

		const cursor = inspectMcpConfig(
			JSON.stringify({
				mcpServers: {
					fs: { command: 'npx', args: ['-y', 'fs', '/b'] },
					gh: {
						command: 'npx',
						env: { GITHUB_TOKEN: '${GITHUB_TOKEN}' },
					},
					onlyCursor: { type: 'streamable-http', url: 'https://mcp.linear.app/mcp' },
				},
			}),
			{ sourcePath: '.cursor/mcp.json' },
		);

		const diff = diffMcpConfigs(claude, cursor);
		expect(diff.addedCount).toBe(1);
		expect(diff.removedCount).toBe(1);
		expect(diff.modifiedCount).toBe(2);
		expect(diff.unchangedCount).toBe(0);
		expect(diff.secretLeakDelta).toBe(-1);
		const fsEntry = diff.entries.find((e) => e.name === 'fs');
		expect(fsEntry?.fieldDiffs.map((f) => f.field)).toContain('args');
		const ghEntry = diff.entries.find((e) => e.name === 'gh');
		expect(ghEntry?.fieldDiffs.map((f) => f.field)).toContain('env');
		expect(ghEntry?.envKeysChanged).toContain('GITHUB_TOKEN');
	});

	it('validates invalid-env, accepts ${env:VAR} and templated URLs, detects AIza/Bearer, and masks args for display', () => {
		const raw = JSON.stringify({
			mcpServers: {
				badEnvObj: { command: 'npx', env: 'not-an-object' },
				badEnvVal: { command: 'npx', env: { PORT: 3000 } },
				templated: {
					command: 'npx',
					args: ['-y', 'pg', 'postgres://user:${DB_PASS}@localhost/app'],
					env: {
						API_KEY: '${env:MY_API_KEY}',
						INPUT_TOKEN: '${input:secret_token}',
						DATABASE_URL: 'postgres://user:${DB_PASS}@localhost/app',
						AUTH_TOKEN: 'Bearer ${API_TOKEN}',
					},
				},
				leaks: {
					command: 'npx',
					args: ['--auth=Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abc1234567890'],
					env: {
						GOOGLE_KEY: 'AIza' + 'SyD-1234567890abcdefghijklmnop12345',
						AUTH_HEADER: 'Bearer supersecrettokenvalue123456',
					},
				},
			},
		});
		const inspected = inspectMcpConfig(raw);
		expect(inspected.issues.filter((i) => i.code === 'invalid-env')).toHaveLength(2);
		expect(inspected.servers.find((s) => s.name === 'templated')?.secretLeakCount).toBe(0);
		expect(inspected.servers.find((s) => s.name === 'leaks')?.secretLeakCount).toBe(3);
		expect(maskArgForDisplay('--token=' + 'ghp_' + '1234567890abcdefghij1234567890abcd')).toBe(
			'--token=ghp_...bcd',
		);
		expect(maskArgForDisplay('--verbose')).toBe('--verbose');
		expect(
			maskArgForDisplay('postgres://user:supersecretpass@host/db?sslmode=require'),
		).toBe('postgres://user:***@host/db?sslmode=require');
		expect(maskArgForDisplay('Bearer dG9rZW52YWx1ZTEyMzQ1Njc4OTA=')).not.toContain(
			'dG9rZW52YWx1ZTEyMzQ1Njc4OTA=',
		);

		const tricky = JSON.stringify({
			mcpServers: {
				db: {
					command: 'npx',
					args: [
						'-y',
						'server-postgres',
						'postgres://user:supersecretpass@host/db?sslmode=require',
						'Bearer dG9rZW52YWx1ZTEyMzQ1Njc4OTA=',
					],
				},
			},
		});
		const red = buildRedactedConfigJson(tricky);
		expect(red.ok).toBe(true);
		expect(red.redactedArgCount).toBe(2);
		expect(red.redactedJson).not.toContain('supersecretpass');
		expect(red.redactedJson).not.toContain('dG9rZW52YWx1ZTEyMzQ1Njc4OTA=');
		expect(red.redactedJson).toContain('postgres://user:${DB_SECRET_1}@host/db?sslmode=require');
		expect(red.redactedJson).toContain('"${DB_SECRET_2}"');
	});

	it('preserves CRLF and user notes when updating managed blocks and generates Bases .base catalog', () => {
		const existing =
			'# Team MCP Inventory\r\n\r\nKeep this manual note.\r\n\r\n' +
			`${MANAGED_BLOCK_START}\r\nold content\r\n${MANAGED_BLOCK_END}\r\n\r\nFooter note.\r\n`;

		const updated = upsertManagedBlock(existing, '## Fresh\nRow 1');
		expect(detectEol(updated)).toBe('\r\n');
		expect(updated).toContain('Keep this manual note.');
		expect(updated).toContain('Footer note.');
		expect(updated).toContain('## Fresh\r\nRow 1');
		expect(updated).not.toContain('old content');

		const cfg = inspectMcpConfig(
			JSON.stringify({ mcpServers: { memory: { command: 'npx', args: ['-y', 'mem'] } } }),
		);
		const invNote = renderInventoryNote(existing, [cfg], '2026-11-27T09:00:00.000Z');
		expect(detectEol(invNote)).toBe('\r\n');
		expect(invNote).toContain('Keep this manual note.');
		expect(invNote).toContain('| .mcp.json | project-mcp | memory | stdio |');

		const srvNote = renderServerCatalogNote(
			cfg.servers[0]!,
			['project-mcp'],
			[],
			null,
			'2026-11-27T09:00:00.000Z',
		);
		expect(srvNote).toContain('type: mcp-server');
		expect(srvNote).toContain('mcp_server: "memory"');

		const baseYaml = renderBasesCatalogFile('MCP-Inventory/Servers');
		expect(baseYaml).toContain('file.inFolder("MCP-Inventory/Servers")');
		expect(baseYaml).toContain('type == "mcp-server"');
		expect(baseYaml).toContain('type: table');
	});

	it('merges configs across strategies and exports zero-secret compliance audits', () => {
		const secret = 'sk-ant-' + 'api03-secretvalue1234567890';
		const left = inspectMcpConfig(
			JSON.stringify({
				mcpServers: {
					shared: { command: 'npx', args: ['-y', 'left'], env: { API_KEY: secret, MODE: 'dev' } },
				},
			}),
			{ sourcePath: 'claude_desktop_config.json' },
		);
		const right = inspectMcpConfig(
			JSON.stringify({
				mcpServers: {
					shared: { command: 'npx', args: ['-y', 'right'], env: { API_KEY: '${API_KEY}' } },
				},
			}),
			{ sourcePath: '.cursor/mcp.json' },
		);

		const mergedUnion = mergeMcpConfigs([left, right], {
			strategy: 'union-rename',
			mode: 'templated',
		});
		expect(mergedUnion.totalServers).toBe(2);
		expect(mergedUnion.conflictsResolved).toBe(1);
		expect(mergedUnion.mergedJson).toContain('"MODE": "${MODE}"');
		expect(mergedUnion.mergedJson).not.toContain(secret);

		const diff = diffMcpConfigs(left, right);
		const md = exportComplianceAuditMarkdown([left, right], diff, '2026-11-27T09:00:00.000Z');
		const json = exportComplianceAuditJson([left, right], diff, '2026-11-27T09:00:00.000Z');
		expect(md).toContain('Compliance status: **FAIL**');
		expect(md).not.toContain(secret);
		expect(json).not.toContain(secret);
		expect(JSON.parse(json).totals.secretLeaks).toBe(1);
	});

	it('passes all golden spec vectors', () => {
		const vecPath = resolve(__dirname, '../../../packages/spec/vectors/agent-mcp-inspector.json');
		if (!existsSync(vecPath)) return;
		const vectors = JSON.parse(readFileSync(vecPath, 'utf8')) as {
			cases: Array<{ name: string; args: unknown[]; expected: Record<string, unknown> }>;
		};
		for (const testCase of vectors.cases) {
			const actual = evaluateMcpInspectorForSpec(testCase.args[0] as never);
			for (const [k, expectedVal] of Object.entries(testCase.expected)) {
				expect((actual as unknown as Record<string, unknown>)[k], `${testCase.name} -> ${k}`).toEqual(
					expectedVal,
				);
			}
		}
	});

	it('parses JSONC configs with comments, trailing commas, and URLs without false syntax errors', () => {
		const rawJsonc = [
			'// Cursor MCP config with comments',
			'{',
			'  /* Remote SSE server with https:// inside string */',
			'  "mcpServers": {',
			'    "docs": {',
			'      "url": "https://example.com/sse", // inline comment',
			'    },',
			'    "docs": {',
			'      "url": "https://example.com/sse-v2",',
			'    },',
			'  },',
			'}',
		].join('\n');

		const stripped = stripJsonCommentsAndTrailingCommas(rawJsonc);
		expect(stripped).toContain('https://example.com/sse');

		const inspected = inspectMcpConfig(rawJsonc, { sourcePath: '.cursor/mcp.json' });
		expect(inspected.summary.validJson).toBe(true);
		expect(inspected.summary.serverCount).toBe(1);
		expect(inspected.summary.duplicateKeyCount).toBe(1);
		const dupIssue = inspected.issues.find((i) => i.code === 'duplicate-server-key');
		expect(dupIssue?.line).toBe(8);

		const redacted = buildRedactedConfigJson(rawJsonc);
		expect(redacted.ok).toBe(true);
	});

	it('extracts fenced JSON and JSONC snippets when fence info includes titles or leading comments', () => {
		const md = [
			'# Setup',
			'',
			'```jsonc title="cursor-mcp.json" copy',
			'// Local MCP servers',
			'{',
			'  "mcpServers": {',
			'    "local": { "command": "npx", "args": ["-y", "mcp-local"], },',
			'  },',
			'}',
			'```',
		].join('\n');

		const snippets = extractMcpJsonSnippetsFromMarkdown(md, 'Setup.md');
		expect(snippets).toHaveLength(1);
		expect(snippets[0]?.lineStart).toBe(3);
		const inspected = inspectMcpConfig(snippets[0]!.rawJson, { sourcePath: 'Setup.md' });
		expect(inspected.summary.validJson).toBe(true);
		expect(inspected.summary.serverCount).toBe(1);
	});
});
