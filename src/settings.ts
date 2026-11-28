import { PluginSettingTab, Setting, type SettingDefinitionItem } from 'obsidian';
import { sponsorsSettingItems } from './license/github-obsidian';
import { normalizeFolderPath, type ExportMode, type MergeStrategy } from './mcp-inspector-core';
import { isPro, PRO_UI, proGoUrl } from './pro';
import type AgentMcpInspectorPlugin from './main';

export interface AgentMcpInspectorSettings {
	scanMarkdownSnippets: boolean;
	additionalConfigPaths: string;
	// Pro settings
	inventoryFolder: string;
	auditExportFolder: string;
	defaultMergeStrategy: MergeStrategy;
	defaultExportMode: ExportMode;
	generateBasesCatalog: boolean;
}

export const DEFAULT_SETTINGS: AgentMcpInspectorSettings = {
	scanMarkdownSnippets: true,
	additionalConfigPaths: '.mcp.json, claude_desktop_config.json, .cursor/mcp.json',
	inventoryFolder: 'MCP-Inventory',
	auditExportFolder: 'MCP-Audits',
	defaultMergeStrategy: 'prefer-right',
	defaultExportMode: 'redacted',
	generateBasesCatalog: true,
};

export function parseCommaList(raw: string): string[] {
	return raw
		.split(',')
		.map((part) => part.trim())
		.filter((part) => part.length > 0);
}

/** Fills gaps and drops bad values from saved data, so old or hand-edited data.json never breaks the plugin. */
export function normalizeSettings(
	saved: Partial<AgentMcpInspectorSettings> | null | undefined,
): AgentMcpInspectorSettings {
	const s = saved ?? {};

	const additionalConfigPaths =
		typeof s.additionalConfigPaths === 'string' && s.additionalConfigPaths.trim().length > 0
			? s.additionalConfigPaths.trim()
			: DEFAULT_SETTINGS.additionalConfigPaths;

	const rawInv =
		typeof s.inventoryFolder === 'string'
			? normalizeFolderPath(s.inventoryFolder)
			: DEFAULT_SETTINGS.inventoryFolder;
	const inventoryFolder = rawInv || DEFAULT_SETTINGS.inventoryFolder;

	const rawAudits =
		typeof s.auditExportFolder === 'string'
			? normalizeFolderPath(s.auditExportFolder)
			: DEFAULT_SETTINGS.auditExportFolder;
	const auditExportFolder = rawAudits || DEFAULT_SETTINGS.auditExportFolder;

	const validStrategies: ReadonlySet<MergeStrategy> = new Set([
		'prefer-left',
		'prefer-right',
		'union-rename',
	]);
	const defaultMergeStrategy: MergeStrategy =
		typeof s.defaultMergeStrategy === 'string' && validStrategies.has(s.defaultMergeStrategy)
			? s.defaultMergeStrategy
			: DEFAULT_SETTINGS.defaultMergeStrategy;

	const defaultExportMode: ExportMode =
		s.defaultExportMode === 'templated' || s.defaultExportMode === 'redacted'
			? s.defaultExportMode
			: DEFAULT_SETTINGS.defaultExportMode;

	return {
		scanMarkdownSnippets:
			typeof s.scanMarkdownSnippets === 'boolean'
				? s.scanMarkdownSnippets
				: DEFAULT_SETTINGS.scanMarkdownSnippets,
		additionalConfigPaths,
		inventoryFolder,
		auditExportFolder,
		defaultMergeStrategy,
		defaultExportMode,
		generateBasesCatalog:
			typeof s.generateBasesCatalog === 'boolean'
				? s.generateBasesCatalog
				: DEFAULT_SETTINGS.generateBasesCatalog,
	};
}

export class AgentMcpInspectorSettingTab extends PluginSettingTab {
	declare plugin: AgentMcpInspectorPlugin;

	getSettingDefinitions(): SettingDefinitionItem[] {
		const p = this.plugin;
		return [
			{
				type: 'group',
				heading: 'Config discovery (free)',
				items: [
					{
						name: 'Scan Markdown JSON snippets',
						desc: 'Detect fenced JSON blocks containing mcpServers or servers inside vault Markdown notes.',
						control: {
							type: 'toggle',
							key: 'scanMarkdownSnippets',
							defaultValue: DEFAULT_SETTINGS.scanMarkdownSnippets,
						},
					},
					{
						name: 'Config file names',
						desc: 'Comma-separated MCP config file names or relative paths to prioritize when scanning your vault.',
						control: {
							type: 'text',
							key: 'additionalConfigPaths',
							defaultValue: DEFAULT_SETTINGS.additionalConfigPaths,
						},
					},
				],
			},
			{
				type: 'group',
				heading: 'Inventory, merge, and audit (pro)',
				items: [
					{
						name: 'Inventory folder',
						desc: 'Pro: vault folder where the managed-block MCP Server Inventory note, server notes, and Bases .base catalog are written.',
						control: {
							type: 'text',
							key: 'inventoryFolder',
							defaultValue: DEFAULT_SETTINGS.inventoryFolder,
						},
					},
					{
						name: 'Generate Bases .base catalog',
						desc: 'Pro: also generate an Obsidian Bases .base table view for all cataloged MCP server notes.',
						control: {
							type: 'toggle',
							key: 'generateBasesCatalog',
							defaultValue: DEFAULT_SETTINGS.generateBasesCatalog,
						},
					},
					{
						name: 'Audit export folder',
						desc: 'Pro: vault folder where Markdown and JSON compliance audit reports are written.',
						control: {
							type: 'text',
							key: 'auditExportFolder',
							defaultValue: DEFAULT_SETTINGS.auditExportFolder,
						},
					},
					{
						name: 'Default merge strategy',
						desc: 'Pro: how duplicate server names are resolved when merging configs across clients.',
						control: {
							type: 'dropdown',
							key: 'defaultMergeStrategy',
							defaultValue: DEFAULT_SETTINGS.defaultMergeStrategy,
							options: {
								'prefer-right': 'Prefer right config',
								'prefer-left': 'Prefer left config',
								'union-rename': 'Keep both (rename with client suffix)',
							},
						},
					},
					{
						name: 'Default merge export mode',
						desc: 'Pro: redact only detected secrets or convert all env values into ${ENV_VAR} placeholders.',
						control: {
							type: 'dropdown',
							key: 'defaultExportMode',
							defaultValue: DEFAULT_SETTINGS.defaultExportMode,
							options: {
								redacted: 'Redacted (secrets replaced with ${ENV_VAR})',
								templated: 'Templated (all env values replaced with ${ENV_VAR})',
							},
						},
					},
					{
						name: 'What pro adds',
						render: (setting: Setting) => {
							setting
								.setName('What pro adds')
								.setDesc(
									'Preview multi-config cross-client diff, managed-block Obsidian inventory and Bases .base catalog generation, merged config export, and compliance audits.',
								)
								.addButton((btn) =>
									btn.setButtonText('Open interactive demos').onClick(() => {
										p.openWhatPro();
									}),
								)
								.addButton((btn) =>
									btn.setButtonText('Learn more').onClick(() => {
										window.open(proGoUrl('settings'), '_blank', 'noopener,noreferrer');
									}),
								);
						},
					},
				],
			},
			...(p.pro ? sponsorsSettingItems(p.pro, PRO_UI) : []),
		];
	}

	getControlValue(key: string): unknown {
		const s = this.plugin.settings;
		return (s as unknown as Record<string, unknown>)[key];
	}

	async setControlValue(key: string, value: unknown): Promise<void> {
		const applied = await this.plugin.updateSetting(key, value);
		if (!applied) {
			this.update();
		}
	}

	/** Exposed for tests/diagnostics. */
	isProActive(): boolean {
		return isPro();
	}
}
