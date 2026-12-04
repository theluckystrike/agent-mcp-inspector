import { Notice, Plugin, TFile, normalizePath, type Modal } from 'obsidian';
import type { SponsorsManager } from './license/index';
import { createGitHubSponsors } from './license/github-obsidian';
import {
	buildRedactedConfigJson,
	detectClientKind,
	diffMcpConfigs,
	exportComplianceAuditMarkdown,
	extractMcpJsonSnippetsFromMarkdown,
	inspectMcpConfig,
	normalizeFolderPath,
	renderBasesCatalogFile,
	renderInventoryNote,
	renderServerCatalogNote,
	slugifyName,
	type ExportMode,
	type McpInspectionResult,
	type McpServerRecord,
	type McpValidationIssue,
} from './mcp-inspector-core';
import { McpInspectorModal, type InspectorTab } from './inspector-modal';
import { bindPro, isPro, onProChange, resetPro, showProNotice, SPONSORS } from './pro';
import {
	AgentMcpInspectorSettingTab,
	DEFAULT_SETTINGS,
	normalizeSettings,
	parseCommaList,
	type AgentMcpInspectorSettings,
} from './settings';
import { WhatProModal } from './what-pro';

const PRO_SETTING_KEYS: ReadonlySet<string> = new Set([
	'inventoryFolder',
	'auditExportFolder',
	'defaultMergeStrategy',
	'defaultExportMode',
	'generateBasesCatalog',
]);

export default class AgentMcpInspectorPlugin extends Plugin {
	settings: AgentMcpInspectorSettings = { ...DEFAULT_SETTINGS };
	pro: SponsorsManager | null = null;
	private settingTab: AgentMcpInspectorSettingTab | null = null;
	private activeModal: Modal | null = null;

	async onload(): Promise<void> {
		await this.loadSettings();

		this.pro = createGitHubSponsors(this.app, this.manifest.id, SPONSORS, this);
		bindPro(this.pro, () => this.openWhatPro());
		this.register(
			onProChange(() => {
				this.settingTab?.update();
			}),
		);
		this.pro.init();
		this.app.workspace.onLayoutReady(() => {
			void this.pro?.refresh();
		});

		this.addRibbonIcon('shield-check', 'Open agent mcp inspector', () => {
			this.openInspectorModal('inspect');
		});

		this.addCommand({
			id: 'open-mcp-inspector',
			name: 'Open mcp config inspector',
			callback: () => {
				this.openInspectorModal('inspect');
			},
		});

		this.addCommand({
			id: 'copy-redacted-active-config',
			name: 'Copy redacted safe mcp config from active file',
			callback: () => {
				void this.copyRedactedFromActiveFile();
			},
		});

		this.addCommand({
			id: 'open-cross-client-diff',
			name: 'Compare mcp configs across clients',
			callback: () => {
				this.openInspectorModal('diff');
			},
		});

		this.addCommand({
			id: 'generate-mcp-inventory',
			name: 'Generate mcp server inventory and bases catalog',
			callback: () => {
				if (!isPro()) {
					showProNotice('MCP Server Inventory & Bases .base catalog');
					return;
				}
				void this.discoverMcpConfigs().then((configs) => this.generateInventoryAndBases(configs));
			},
		});

		this.addCommand({
			id: 'export-compliance-audit',
			name: 'Export mcp compliance audit report',
			callback: () => {
				if (!isPro()) {
					showProNotice('Compliance audit report export');
					return;
				}
				void this.exportQuickAuditReport();
			},
		});

		this.addCommand({
			id: 'open-what-pro',
			name: 'See what pro adds',
			callback: () => {
				this.openWhatPro();
			},
		});

		this.settingTab = new AgentMcpInspectorSettingTab(this.app, this);
		this.addSettingTab(this.settingTab);
	}

	onunload(): void {
		this.closeActiveModal();
		this.pro = null;
		resetPro();
	}

	async loadSettings(): Promise<void> {
		this.settings = normalizeSettings(
			(await this.loadData()) as Partial<AgentMcpInspectorSettings> | null,
		);
	}

	async saveSettings(): Promise<void> {
		await this.saveData(this.settings);
	}

	async updateSetting(key: string, value: unknown): Promise<boolean> {
		if (PRO_SETTING_KEYS.has(key) && !isPro()) {
			showProNotice('Pro inventory, merge, and audit settings');
			return false;
		}
		const merged = {
			...this.settings,
			[key]: value,
		} as Partial<AgentMcpInspectorSettings>;
		this.settings = normalizeSettings(merged);
		await this.saveSettings();
		return true;
	}

	openInspectorModal(tab: InspectorTab = 'inspect'): void {
		this.closeActiveModal();
		const modal = new McpInspectorModal(this.app, this, tab);
		this.activeModal = modal;
		modal.open();
	}

	openWhatPro(): void {
		this.closeActiveModal();
		const modal = new WhatProModal(this.app, () => this.clearActiveModal(modal));
		this.activeModal = modal;
		modal.open();
	}

	closeActiveModal(): void {
		if (this.activeModal) {
			const modal = this.activeModal;
			this.activeModal = null;
			modal.close();
		}
	}

	clearActiveModal(modal: Modal): void {
		if (this.activeModal === modal) {
			this.activeModal = null;
		}
	}

	/**
	 * Discovers MCP configs in the vault:
	 * 1. Explicit configured dotfile/config paths via vault.adapter (e.g. .mcp.json, .cursor/mcp.json)
	 * 2. Visible .json files in the vault matching MCP config patterns or containing mcpServers/servers
	 * 3. Fenced JSON snippets inside Markdown notes (when scanMarkdownSnippets is enabled)
	 */
	async discoverMcpConfigs(): Promise<McpInspectionResult[]> {
		const results: McpInspectionResult[] = [];
		const seenPaths = new Set<string>();
		const configuredPaths = parseCommaList(this.settings.additionalConfigPaths);
		const auditPrefix = `${normalizeFolderPath(this.settings.auditExportFolder)}/`;
		const invPrefix = `${normalizeFolderPath(this.settings.inventoryFolder)}/`;

		// 1. Check explicit configured paths (supports hidden dotfiles like .mcp.json and .cursor/mcp.json)
		for (const rawPath of configuredPaths) {
			const norm = normalizePath(rawPath);
			if (!norm || seenPaths.has(norm.toLowerCase())) continue;
			try {
				const exists = await this.app.vault.adapter.exists(norm);
				if (exists) {
					const raw = await this.app.vault.adapter.read(norm);
					seenPaths.add(norm.toLowerCase());
					results.push(
						inspectMcpConfig(raw, {
							sourcePath: norm,
							label: norm,
							client: detectClientKind(norm),
						}),
					);
				}
			} catch {
				// Ignore unreadable adapter paths
			}
		}

		// 2. Scan indexed vault .json files
		const allFiles = this.app.vault.getFiles().sort((a, b) => a.path.localeCompare(b.path));
		for (const file of allFiles) {
			if (file.extension.toLowerCase() !== 'json') continue;
			if (file.path.startsWith(auditPrefix) || file.path.startsWith(invPrefix)) continue;
			if (seenPaths.has(file.path.toLowerCase())) continue;
			const lowerName = file.name.toLowerCase();
			const looksLikeMcpName =
				lowerName.includes('mcp') || lowerName.includes('claude_desktop_config');
			try {
				const raw = await this.app.vault.cachedRead(file);
				if (looksLikeMcpName || /"(?:mcpServers|servers)"\s*:/.test(raw)) {
					seenPaths.add(file.path.toLowerCase());
					results.push(
						inspectMcpConfig(raw, {
							sourcePath: file.path,
							label: file.path,
							client: detectClientKind(file.path),
						}),
					);
				}
			} catch {
				// Ignore unreadable files
			}
		}

		// 3. Scan Markdown files for fenced MCP JSON snippets
		if (this.settings.scanMarkdownSnippets) {
			const mdFiles = this.app.vault
				.getMarkdownFiles()
				.filter((f) => !f.path.startsWith(auditPrefix) && !f.path.startsWith(invPrefix))
				.sort((a, b) => a.path.localeCompare(b.path));
			for (const file of mdFiles) {
				try {
					const raw = await this.app.vault.cachedRead(file);
					if (!raw.includes('mcpServers') && !raw.includes('"servers"')) continue;
					const snippets = extractMcpJsonSnippetsFromMarkdown(raw, file.path);
					for (const snip of snippets) {
						results.push(
							inspectMcpConfig(snip.rawJson, {
								sourcePath: snip.sourcePath,
								label: snip.label,
								client: 'vault-snippet',
							}),
						);
					}
				} catch {
					// Ignore unreadable notes
				}
			}
		}

		return results;
	}

	private async copyRedactedFromActiveFile(): Promise<void> {
		const active = this.app.workspace.getActiveFile();
		if (!active) {
			new Notice('No active file to redact.');
			return;
		}
		const content = await this.app.vault.cachedRead(active);
		let targetJson = content;
		if (active.extension.toLowerCase() === 'md') {
			const snippets = extractMcpJsonSnippetsFromMarkdown(content, active.path);
			if (snippets.length === 0) {
				new Notice('No fenced JSON config snippet found in the active note.');
				return;
			}
			targetJson = snippets[0]!.rawJson;
		}
		const res = buildRedactedConfigJson(targetJson);
		if (!res.ok) {
			new Notice(`Cannot redact config: ${res.error ?? 'invalid JSON'}`);
			return;
		}
		try {
			await navigator.clipboard.writeText(res.redactedJson);
			new Notice(
				`Copied redacted safe config (${res.redactedEnvCount} env keys, ${res.redactedArgCount} args replaced).`,
			);
		} catch {
			new Notice('Clipboard write failed.');
		}
	}

	/** Pro: Generates managed-block inventory note, per-server catalog notes, and Bases .base file. */
	async generateInventoryAndBases(configs: readonly McpInspectionResult[]): Promise<string | null> {
		if (!isPro()) {
			showProNotice('MCP Server Inventory & Bases .base catalog');
			return null;
		}
		const invFolder = normalizeFolderPath(this.settings.inventoryFolder);
		const serversFolder = `${invFolder}/Servers`;
		await this.ensureFolderExists(invFolder);
		await this.ensureFolderExists(serversFolder);

		const nowIso = new Date().toISOString();
		const invPath = normalizePath(`${invFolder}/MCP-Server-Inventory.md`);
		const existingInv = this.app.vault.getAbstractFileByPath(invPath);
		if (existingInv instanceof TFile) {
			await this.app.vault.process(existingInv, (data) =>
				renderInventoryNote(data, configs, nowIso),
			);
		} else {
			await this.app.vault.create(invPath, renderInventoryNote(null, configs, nowIso));
		}

		// Aggregate unique servers across configs, merging env keys, leak/issue counts, and client variants
		const serverAgg = new Map<
			string,
			{
				records: Array<{ client: string; label: string; record: McpServerRecord }>;
				clients: Set<string>;
				issues: McpValidationIssue[];
			}
		>();
		for (const cfg of configs) {
			for (const srv of cfg.servers) {
				const srvIssues = cfg.issues.filter((i) => i.serverName === srv.name);
				const prev = serverAgg.get(srv.name);
				if (!prev) {
					serverAgg.set(srv.name, {
						records: [{ client: cfg.client, label: cfg.label, record: srv }],
						clients: new Set([cfg.client]),
						issues: [...srvIssues],
					});
				} else {
					prev.records.push({ client: cfg.client, label: cfg.label, record: srv });
					prev.clients.add(cfg.client);
					prev.issues.push(...srvIssues);
				}
			}
		}

		const usedSlugs = new Set<string>();
		for (const [name, entry] of serverAgg) {
			const baseSlug = slugifyName(name, 'mcp-server');
			let finalSlug = baseSlug;
			let slugCounter = 2;
			while (usedSlugs.has(finalSlug)) {
				finalSlug = `${baseSlug}-${slugCounter}`;
				slugCounter += 1;
			}
			usedSlugs.add(finalSlug);

			const first = entry.records[0]!.record;
			const mergedEnvKeys = [
				...new Set(entry.records.flatMap((r) => r.record.envKeys)),
			].sort((a, b) => a.localeCompare(b));
			const envByKey = new Map<string, McpServerRecord['envEntries'][number]>();
			for (const item of entry.records) {
				for (const env of item.record.envEntries) {
					const existingEnv = envByKey.get(env.key);
					if (!existingEnv || (env.isSecretRisk && !existingEnv.isSecretRisk)) {
						envByKey.set(env.key, env);
					}
				}
			}
			const totalSecretLeaks = entry.records.reduce(
				(acc, r) => acc + r.record.secretLeakCount,
				0,
			);
			const totalIssues = entry.records.reduce((acc, r) => acc + r.record.issueCount, 0);
			const uniqueTransports = [...new Set(entry.records.map((r) => r.record.transport))];
			const uniqueCommands = [
				...new Set(entry.records.map((r) => r.record.command).filter((v): v is string => !!v)),
			];
			const uniqueUrls = [
				...new Set(entry.records.map((r) => r.record.url).filter((v): v is string => !!v)),
			];
			const mergedRecord: McpServerRecord = {
				...first,
				transport: uniqueTransports.length === 1 ? first.transport : first.transport,
				command: uniqueCommands.length > 0 ? uniqueCommands.join(' | ') : null,
				url: uniqueUrls.length > 0 ? uniqueUrls.join(' | ') : null,
				envCount: mergedEnvKeys.length,
				envKeys: mergedEnvKeys,
				envEntries: mergedEnvKeys.map((k) => envByKey.get(k)!),
				secretLeakCount: totalSecretLeaks,
				issueCount: totalIssues,
			};

			const notePath = normalizePath(`${serversFolder}/${finalSlug}.md`);
			const existingNote = this.app.vault.getAbstractFileByPath(notePath);
			const clients = [...entry.clients].sort();
			if (existingNote instanceof TFile) {
				await this.app.vault.process(existingNote, (data) =>
					renderServerCatalogNote(mergedRecord, clients, entry.issues, data, nowIso),
				);
			} else {
				await this.app.vault.create(
					notePath,
					renderServerCatalogNote(mergedRecord, clients, entry.issues, null, nowIso),
				);
			}
		}

		if (this.settings.generateBasesCatalog) {
			const basePath = normalizePath(`${invFolder}/MCP-Servers.base`);
			const baseContent = renderBasesCatalogFile(serversFolder);
			const existingBase = this.app.vault.getAbstractFileByPath(basePath);
			if (existingBase instanceof TFile) {
				await this.app.vault.modify(existingBase, baseContent);
			} else {
				await this.app.vault.create(basePath, baseContent);
			}
		}

		new Notice(
			`Generated MCP inventory (${serverAgg.size} servers) in ${invFolder}/.${this.settings.generateBasesCatalog ? ' Bases .base catalog updated.' : ''}`,
		);
		return invPath;
	}

	async writeMergedConfig(mergedJson: string, mode: ExportMode): Promise<string | null> {
		if (!isPro()) {
			showProNotice('Merged config export');
			return null;
		}
		const folder = normalizeFolderPath(this.settings.auditExportFolder);
		await this.ensureFolderExists(folder);
		const stamp = new Date().toISOString().replace(/[:.]/g, '-').slice(0, 19);
		const targetPath = this.uniqueVaultPath(folder, `${stamp}-merged-${mode}.mcp`, 'json');
		await this.app.vault.create(targetPath, mergedJson);
		new Notice(`Saved merged config to ${targetPath}.`);
		return targetPath;
	}

	async writeAuditReport(format: 'md' | 'json', content: string): Promise<string | null> {
		if (!isPro()) {
			showProNotice('Compliance audit report export');
			return null;
		}
		const folder = normalizeFolderPath(this.settings.auditExportFolder);
		await this.ensureFolderExists(folder);
		const stamp = new Date().toISOString().replace(/[:.]/g, '-').slice(0, 19);
		const targetPath = this.uniqueVaultPath(folder, `${stamp}-mcp-compliance-audit`, format);
		await this.app.vault.create(targetPath, content);
		new Notice(`Exported compliance audit to ${targetPath}.`);
		return targetPath;
	}

	private uniqueVaultPath(folder: string, baseName: string, ext: string): string {
		let candidate = normalizePath(`${folder}/${baseName}.${ext}`);
		let counter = 2;
		while (this.app.vault.getAbstractFileByPath(candidate)) {
			candidate = normalizePath(`${folder}/${baseName}-${counter}.${ext}`);
			counter += 1;
		}
		return candidate;
	}

	private async exportQuickAuditReport(): Promise<void> {
		const configs = await this.discoverMcpConfigs();
		const diff = configs.length >= 2 ? diffMcpConfigs(configs[0]!, configs[1]!) : null;
		const md = exportComplianceAuditMarkdown(configs, diff, new Date().toISOString());
		await this.writeAuditReport('md', md);
	}

	private async ensureFolderExists(folderPath: string): Promise<void> {
		const segments = normalizeFolderPath(folderPath).split('/').filter(Boolean);
		let current = '';
		for (const seg of segments) {
			current = current ? `${current}/${seg}` : seg;
			const norm = normalizePath(current);
			if (!this.app.vault.getAbstractFileByPath(norm)) {
				await this.app.vault.createFolder(norm);
			}
		}
	}
}

export const NOTEMODS_TIER2_META = { cutoff: '2026-12-04T00:00:00Z', oneTimeTier: 690565, monthlyTier: 690564, oneTimeUsd: 29, monthlyUsd: 9 };
