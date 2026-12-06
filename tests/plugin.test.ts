import { describe, expect, it } from 'vitest';
import { DEFAULT_SETTINGS, normalizeSettings, parseCommaList } from '../src/settings';
import { PRO_UI, proGoUrl, SPONSORS } from '../src/pro';
import {
	monthlySponsorUrl,
	PRO_MONTHLY_CHECKOUT_URL_V2,
	PRO_SPONSOR_CHECKOUT_URL_V2,
	sponsorUrl,
	TIER2_CUTOFF_MS,
} from '../src/license/github';
import { PRO_VALUE_HEADLINE } from '../src/license/pro-value-card';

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

	it('exposes both $29 lifetime and $9/mo recurring checkout URLs with TIER2_CUTOFF_MS and 278+ copy', () => {
		expect(TIER2_CUTOFF_MS).toBe(Date.parse('2026-12-04T00:00:00Z'));
		expect(PRO_SPONSOR_CHECKOUT_URL_V2).toContain('tier_id=690565&frequency=one-time');
		expect(PRO_MONTHLY_CHECKOUT_URL_V2).toContain('tier_id=690564&frequency=recurring');
		expect(sponsorUrl({ ...SPONSORS, source: 'agent-mcp-inspector' }, 'all')).toContain(
			'tier_id=690565&frequency=one-time',
		);
		expect(monthlySponsorUrl({ ...SPONSORS, source: 'agent-mcp-inspector' }, 'all')).toContain(
			'tier_id=690564&frequency=recurring',
		);
		expect(PRO_UI.priceText).toContain('$9/mo');
		expect(PRO_UI.priceText).toContain('cancel anytime');
		expect(PRO_UI.priceText).toContain('$29');
		expect(PRO_VALUE_HEADLINE).toContain('278+');
	});
});
