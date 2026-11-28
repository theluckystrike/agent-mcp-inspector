import { describe, expect, it } from 'vitest';
import { DEFAULT_SETTINGS, normalizeSettings, parseCommaList } from '../src/settings';
import { proGoUrl } from '../src/pro';

describe('agent-mcp-inspector settings and pro helpers', () => {
	it('normalizes missing and malformed settings safely', () => {
		const normalized = normalizeSettings({
			scanMarkdownSnippets: 'nope' as unknown as boolean,
			additionalConfigPaths: '   ',
			inventoryFolder: '///MCP-Out///',
			auditExportFolder: '',
			defaultMergeStrategy: 'invalid' as unknown as 'prefer-right',
			defaultExportMode: 'templated',
			generateBasesCatalog: false,
		});

		expect(normalized).toEqual({
			scanMarkdownSnippets: DEFAULT_SETTINGS.scanMarkdownSnippets,
			additionalConfigPaths: DEFAULT_SETTINGS.additionalConfigPaths,
			inventoryFolder: 'MCP-Out',
			auditExportFolder: DEFAULT_SETTINGS.auditExportFolder,
			defaultMergeStrategy: DEFAULT_SETTINGS.defaultMergeStrategy,
			defaultExportMode: 'templated',
			generateBasesCatalog: false,
		});
	});

	it('parses comma-separated config paths cleanly', () => {
		expect(parseCommaList(' .mcp.json , , claude_desktop_config.json ')).toEqual([
			'.mcp.json',
			'claude_desktop_config.json',
		]);
	});

	it('builds notemods pro go URLs with no hardcoded GitHub Sponsors links', () => {
		expect(proGoUrl('settings')).toBe('https://notemods.com/pro/go?p=agent-mcp-inspector&s=settings');
		expect(proGoUrl('modal')).toBe('https://notemods.com/pro/go?p=agent-mcp-inspector&s=modal');
	});
});
