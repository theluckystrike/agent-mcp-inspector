import { Modal, Notice, type App } from 'obsidian';
import {
	buildRedactedConfigJson,
	diffMcpConfigs,
	exportComplianceAuditJson,
	exportComplianceAuditMarkdown,
	inspectMcpConfig,
	maskArgForDisplay,
	mergeMcpConfigs,
	type ExportMode,
	type McpInspectionResult,
	type MergeStrategy,
} from './mcp-inspector-core';
import { isPro } from './pro';
import { PRO_MONTHLY_CHECKOUT_URL_V2, PRO_SPONSOR_CHECKOUT_URL_V2 } from './license/github';
import type AgentMcpInspectorPlugin from './main';

export type InspectorTab = 'inspect' | 'diff' | 'export';

export class McpInspectorModal extends Modal {
	private plugin: AgentMcpInspectorPlugin;
	private activeTab: InspectorTab;
	private configs: McpInspectionResult[] = [];
	private selectedIndex = 0;
	private selectedServerName: string | null = null;
	private showPasteEditor = false;
	private pastedJson = '';
	private pastedResult: McpInspectionResult | null = null;
	private leftDiffIndex = 0;
	private rightDiffIndex = 1;
	private mergeStrategy: MergeStrategy;
	private mergeMode: ExportMode;
	private rootEl: HTMLElement | null = null;
	private liveStatusEl: HTMLElement | null = null;
	private liveStatusMessage = '';
	private isClosed = false;

	constructor(app: App, plugin: AgentMcpInspectorPlugin, initialTab: InspectorTab = 'inspect') {
		super(app);
		this.plugin = plugin;
		this.activeTab = initialTab;
		this.mergeStrategy = plugin.settings.defaultMergeStrategy;
		this.mergeMode = plugin.settings.defaultExportMode;
	}

	onOpen(): void {
		const { contentEl, modalEl } = this;
		this.isClosed = false;
		modalEl.addClass('ami-modal-shell');
		contentEl.empty();
		this.rootEl = contentEl.createDiv({ cls: 'ami-modal-root' });
		this.rootEl.createEl('p', {
			cls: 'ami-loading',
			text: 'Scanning vault configs...',
			attr: { role: 'status', 'aria-live': 'polite' },
		});
		void this.reloadConfigs();
	}

	onClose(): void {
		this.isClosed = true;
		this.modalEl.removeClass('ami-modal-shell');
		this.contentEl.empty();
		this.rootEl = null;
		this.liveStatusEl = null;
		this.plugin.clearActiveModal(this);
	}

	private announceStatus(message: string): void {
		this.liveStatusMessage = message;
		if (this.liveStatusEl) {
			this.liveStatusEl.setText(message);
		}
	}

	private async reloadConfigs(): Promise<void> {
		try {
			this.configs = await this.plugin.discoverMcpConfigs();
		} catch {
			if (this.isClosed) return;
			this.configs = [];
			this.liveStatusMessage = 'Unable to scan vault configs. Paste JSON to inspect locally.';
			this.render();
			return;
		}
		if (this.isClosed) return;
		if (this.selectedIndex >= this.configs.length) {
			this.selectedIndex = 0;
		}
		if (this.leftDiffIndex >= this.configs.length) {
			this.leftDiffIndex = 0;
		}
		if (this.rightDiffIndex >= this.configs.length) {
			this.rightDiffIndex = Math.min(1, Math.max(0, this.configs.length - 1));
		}
		if (this.configs.length >= 2 && this.leftDiffIndex === this.rightDiffIndex) {
			this.rightDiffIndex = this.leftDiffIndex === 0 ? 1 : 0;
		}
		this.liveStatusMessage =
			this.configs.length === 0
				? 'No MCP configs found in vault.'
				: `Found ${this.configs.length} MCP config${this.configs.length === 1 ? '' : 's'} in vault.`;
		this.render();
	}

	private getActiveInspection(): McpInspectionResult | null {
		if (this.showPasteEditor && this.pastedResult) {
			return this.pastedResult;
		}
		return this.configs[this.selectedIndex] ?? null;
	}

	private render(): void {
		const root = this.rootEl;
		if (!root) return;
		root.empty();

		// Header
		const header = root.createDiv({ cls: 'ami-header' });
		header.createEl('h2', { text: 'Agent mcp inspector' });

		const headerActions = header.createDiv({ cls: 'ami-header-actions' });
		const rescanBtn = headerActions.createEl('button', {
			cls: 'ami-btn',
			text: 'Rescan vault',
		});
		rescanBtn.type = 'button';
		rescanBtn.dataset.amiAction = 'rescan';
		rescanBtn.addEventListener('click', () => {
			void this.reloadConfigs();
		});

		const pasteBtn = headerActions.createEl('button', {
			cls: `ami-btn${this.showPasteEditor ? ' is-active' : ''}`,
			text: this.showPasteEditor ? 'Use vault configs' : 'Paste JSON',
		});
		pasteBtn.type = 'button';
		pasteBtn.dataset.amiAction = 'toggle-paste';
		pasteBtn.addEventListener('click', () => {
			this.showPasteEditor = !this.showPasteEditor;
			if (this.showPasteEditor) {
				this.activeTab = 'inspect';
			}
			if (this.showPasteEditor && !this.pastedJson) {
				const current = this.configs[this.selectedIndex];
				this.pastedJson =
					current?.rawJson ??
					JSON.stringify(
						{
							mcpServers: {
								filesystem: {
									command: 'npx',
									args: ['-y', '@modelcontextprotocol/server-filesystem', '.'],
								},
							},
						},
						null,
						2,
					);
				this.pastedResult = inspectMcpConfig(this.pastedJson, {
					sourcePath: 'pasted.mcp.json',
					label: 'Pasted JSON',
				});
			}
			this.render();
		});

		// Tab bar
		const tabs = root.createDiv({
			cls: 'ami-tab-bar',
			attr: { role: 'tablist', 'aria-label': 'Inspector sections' },
		});
		const tabDefs: ReadonlyArray<{ id: InspectorTab; label: string }> = [
			{ id: 'inspect', label: 'Inspect (free)' },
			{ id: 'diff', label: 'Cross-client diff (pro)' },
			{ id: 'export', label: 'Inventory & export (pro)' },
		];
		tabDefs.forEach((def, idx) => {
			const isSelected = this.activeTab === def.id;
			const btn = tabs.createEl('button', {
				cls: `ami-tab-btn${isSelected ? ' is-active' : ''}`,
				text: def.label,
				attr: {
					role: 'tab',
					'aria-selected': String(isSelected),
					'aria-controls': `ami-tabpanel-${def.id}`,
					id: `ami-tab-${def.id}`,
				},
			});
			btn.type = 'button';
			btn.tabIndex = isSelected ? 0 : -1;
			btn.dataset.amiTab = def.id;
			btn.addEventListener('click', () => {
				this.activeTab = def.id;
				this.render();
			});
			btn.addEventListener('keydown', (evt: KeyboardEvent) => {
				let nextIdx: number | null = null;
				if (evt.key === 'ArrowRight') nextIdx = (idx + 1) % tabDefs.length;
				else if (evt.key === 'ArrowLeft') nextIdx = (idx - 1 + tabDefs.length) % tabDefs.length;
				else if (evt.key === 'Home') nextIdx = 0;
				else if (evt.key === 'End') nextIdx = tabDefs.length - 1;
				if (nextIdx !== null) {
					evt.preventDefault();
					const targetDef = tabDefs[nextIdx]!;
					this.activeTab = targetDef.id;
					this.render();
					const nextBtn = this.rootEl?.querySelector<HTMLButtonElement>(`[data-ami-tab="${targetDef.id}"]`);
					nextBtn?.focus();
				}
			});
		});

		this.liveStatusEl = root.createDiv({
			cls: 'ami-live-status',
			text: this.liveStatusMessage,
			attr: { role: 'status', 'aria-live': 'polite' },
		});

		const body = root.createDiv({
			cls: 'ami-body',
			attr: {
				role: 'tabpanel',
				id: `ami-tabpanel-${this.activeTab}`,
				'aria-labelledby': `ami-tab-${this.activeTab}`,
			},
		});
		if (this.activeTab === 'inspect') {
			this.renderInspectTab(body);
		} else if (this.activeTab === 'diff') {
			this.renderDiffTab(body);
		} else {
			this.renderExportTab(body);
		}
	}

	private renderInspectTab(container: HTMLElement): void {
		if (this.showPasteEditor) {
			const editorWrap = container.createDiv({ cls: 'ami-paste-wrap' });
			const pasteLabel = editorWrap.createEl('label', {
				cls: 'ami-label',
				text: 'Paste or edit JSON config (inspected locally, zero network):',
			});
			pasteLabel.htmlFor = 'ami-paste-json-input';
			const textarea = editorWrap.createEl('textarea', { cls: 'ami-textarea' });
			textarea.id = 'ami-paste-json-input';
			textarea.rows = 7;
			textarea.value = this.pastedJson;
			textarea.dataset.amiInput = 'paste-json';
			textarea.addEventListener('input', () => {
				this.pastedJson = textarea.value;
			});

			const pasteActions = editorWrap.createDiv({ cls: 'ami-inline-actions' });
			const parseBtn = pasteActions.createEl('button', {
				cls: 'mod-cta',
				text: 'Inspect pasted JSON',
			});
			parseBtn.type = 'button';
			parseBtn.dataset.amiAction = 'inspect-pasted';
			parseBtn.addEventListener('click', () => {
				this.pastedJson = textarea.value;
				this.pastedResult = inspectMcpConfig(this.pastedJson, {
					sourcePath: 'pasted.mcp.json',
					label: 'Pasted JSON',
				});
				this.selectedServerName = null;
				this.liveStatusMessage = `Inspected pasted JSON: ${this.pastedResult.summary.serverCount} server${this.pastedResult.summary.serverCount === 1 ? '' : 's'}, ${this.pastedResult.issues.length} finding${this.pastedResult.issues.length === 1 ? '' : 's'}.`;
				this.render();
			});
		} else {
			const pickerRow = container.createDiv({ cls: 'ami-picker-row' });
			const pickerLabel = pickerRow.createEl('label', { cls: 'ami-label', text: 'Config source:' });
			pickerLabel.htmlFor = 'ami-config-select';
			const select = pickerRow.createEl('select', { cls: 'dropdown ami-select' });
			select.id = 'ami-config-select';
			select.dataset.amiSelect = 'config';

			if (this.configs.length === 0) {
				select.createEl('option', { text: 'No configs found in vault', value: '' });
			} else {
				this.configs.forEach((cfg, idx) => {
					const opt = select.createEl('option', {
						text: `${cfg.label} (${cfg.client} — ${cfg.summary.serverCount} servers)`,
						value: String(idx),
					});
					if (idx === this.selectedIndex) opt.selected = true;
				});
				select.addEventListener('change', () => {
					this.selectedIndex = Number.parseInt(select.value, 10) || 0;
					this.selectedServerName = null;
					this.render();
				});
			}

			const copyBtn = pickerRow.createEl('button', {
				cls: 'mod-cta',
				text: 'Copy redacted safe config',
			});
			copyBtn.type = 'button';
			copyBtn.dataset.amiAction = 'copy-redacted';
			copyBtn.disabled = this.configs.length === 0;
			copyBtn.addEventListener('click', () => {
				void this.copyRedactedActive();
			});
		}

		const active = this.getActiveInspection();
		if (!active) {
			container.createEl('p', {
				cls: 'ami-empty',
				text: 'No config files or fenced JSON snippets were found in this vault. Select paste JSON above to inspect any config.',
			});
			return;
		}

		if (this.showPasteEditor) {
			const pasteCopyRow = container.createDiv({ cls: 'ami-inline-actions' });
			const copyBtn = pasteCopyRow.createEl('button', {
				cls: 'mod-cta',
				text: 'Copy redacted safe config',
			});
			copyBtn.type = 'button';
			copyBtn.dataset.amiAction = 'copy-redacted';
			copyBtn.addEventListener('click', () => {
				void this.copyRedactedActive();
			});
		}

		// Summary stat cards
		const stats = container.createDiv({ cls: 'ami-stats-grid' });
		this.renderStatCard(stats, 'Servers', String(active.summary.serverCount), 'neutral');
		this.renderStatCard(
			stats,
			'Errors',
			String(active.summary.errorCount),
			active.summary.errorCount > 0 ? 'danger' : 'ok',
		);
		this.renderStatCard(
			stats,
			'Secret leaks',
			String(active.summary.secretLeakCount),
			active.summary.secretLeakCount > 0 ? 'danger' : 'ok',
		);
		this.renderStatCard(
			stats,
			'Duplicate keys',
			String(active.summary.duplicateKeyCount),
			active.summary.duplicateKeyCount > 0 ? 'warn' : 'ok',
		);
		this.renderStatCard(stats, 'Env keys', String(active.summary.totalEnvKeys), 'neutral');

		// Servers table
		const tableSection = container.createDiv({ cls: 'ami-section' });
		tableSection.createEl('h3', { text: `Configured servers (${active.servers.length})` });

		if (active.servers.length === 0) {
			tableSection.createEl('p', {
				cls: 'ami-empty',
				text: 'No servers parsed from this config.',
			});
		} else {
			const tableWrap = tableSection.createDiv({ cls: 'ami-table-wrap' });
			const table = tableWrap.createEl('table', { cls: 'ami-table' });
			const thead = table.createEl('thead');
			const headRow = thead.createEl('tr');
			for (const col of ['Server', 'Transport', 'Command / URL', 'Args', 'Env', 'Status']) {
				headRow.createEl('th', { text: col });
			}
			const tbody = table.createEl('tbody');
			for (const srv of active.servers) {
				const isSelected = this.selectedServerName === srv.name;
				const tr = tbody.createEl('tr', {
					cls: `ami-server-row${isSelected ? ' is-selected' : ''}`,
					attr: {
						'aria-expanded': String(isSelected),
						'aria-label': `${srv.name} server (${srv.transport}), press Enter or Space to toggle details`,
					},
				});
				tr.tabIndex = 0;
				tr.dataset.amiServer = srv.name;
				const toggleServerSelection = (): void => {
					this.selectedServerName = this.selectedServerName === srv.name ? null : srv.name;
					this.render();
				};
				tr.addEventListener('click', toggleServerSelection);
				tr.addEventListener('keydown', (evt: KeyboardEvent) => {
					if (evt.key === 'Enter' || evt.key === ' ') {
						evt.preventDefault();
						toggleServerSelection();
					}
				});

				tr.createEl('td', { cls: 'ami-cell-name', text: srv.name });
				const transportTd = tr.createEl('td');
				transportTd.createSpan({
					cls: `ami-badge ami-badge-${srv.transport}`,
					text: srv.transport,
				});
				tr.createEl('td', {
					cls: 'ami-cell-mono',
					text: srv.command ?? srv.url ?? '(missing)',
				});
				tr.createEl('td', { text: String(srv.args.length) });
				tr.createEl('td', { text: String(srv.envCount) });

				const statusTd = tr.createEl('td');
				if (srv.secretLeakCount > 0) {
					statusTd.createSpan({
						cls: 'ami-badge ami-badge-danger',
						text: `${srv.secretLeakCount} leak${srv.secretLeakCount === 1 ? '' : 's'}`,
					});
				} else if (srv.issueCount > 0) {
					statusTd.createSpan({
						cls: 'ami-badge ami-badge-warn',
						text: `${srv.issueCount} issue${srv.issueCount === 1 ? '' : 's'}`,
					});
				} else {
					statusTd.createSpan({ cls: 'ami-badge ami-badge-ok', text: 'OK' });
				}
			}

			if (this.selectedServerName) {
				const srv = active.servers.find((s) => s.name === this.selectedServerName);
				if (srv) {
					const detail = tableSection.createDiv({ cls: 'ami-detail-card' });
					detail.createEl('h4', { text: `Server details: ${srv.name}` });
					detail.createDiv({
						cls: 'ami-detail-line',
						text: `Transport: ${srv.transport} | Command: ${srv.command ?? '(none)'}${srv.url ? ` | URL: ${srv.url}` : ''}`,
					});
					detail.createDiv({
						cls: 'ami-detail-line',
						text: `Args (${srv.args.length}): ${srv.args.length > 0 ? srv.args.map((a) => maskArgForDisplay(a)).join(' ') : '(none)'}`,
					});
					if (srv.envEntries.length > 0) {
						const envList = detail.createEl('ul', { cls: 'ami-env-list' });
						for (const env of srv.envEntries) {
							const li = envList.createEl('li', {
								cls: env.isSecretRisk ? 'ami-env-risk' : 'ami-env-safe',
							});
							li.setText(
								`${env.key} = ${env.maskedValue}${env.isSecretRisk ? ' [SECRET LEAK]' : env.isPlaceholder ? ' [placeholder]' : ''}`,
							);
						}
					}
				}
			}
		}

		// Issues section
		const issuesSection = container.createDiv({ cls: 'ami-section' });
		issuesSection.createEl('h3', { text: `Validation & security findings (${active.issues.length})` });
		if (active.issues.length === 0) {
			issuesSection.createEl('p', {
				cls: 'ami-ok-banner',
				text: 'No JSON syntax errors, duplicate server keys, missing commands, or hardcoded secret leaks detected.',
			});
		} else {
			const list = issuesSection.createEl('ul', { cls: 'ami-issue-list' });
			for (const issue of active.issues) {
				const li = list.createEl('li', { cls: `ami-issue-item ami-issue-${issue.severity}` });
				li.dataset.amiIssueCode = issue.code;
				const badge = li.createSpan({
					cls: `ami-badge ami-badge-${issue.severity === 'error' ? 'danger' : 'warn'}`,
					text: issue.code,
				});
				badge.setAttr('aria-label', issue.severity);
				li.appendText(` ${issue.message}`);
				if (issue.maskedPreview) {
					li.createEl('code', { cls: 'ami-masked-code', text: ` (${issue.maskedPreview})` });
				}
			}
		}
	}

	private renderDiffTab(container: HTMLElement): void {
		if (!isPro()) {
			this.renderProGateCard(
				container,
				'Multi-config cross-client diff',
				'Compare Claude Desktop, Cursor, and project .mcp.json configs side-by-side to spot added, removed, or drifted servers and secret-leak deltas.',
			);
			return;
		}

		if (this.configs.length < 2) {
			container.createEl('p', {
				cls: 'ami-empty',
				text: 'Add at least two config files or Markdown JSON snippets to your vault to compare clients side-by-side.',
			});
			return;
		}

		const controls = container.createDiv({ cls: 'ami-diff-controls' });
		const leftSelect = controls.createEl('select', {
			cls: 'dropdown ami-select',
			attr: { 'aria-label': 'Left config for diff' },
		});
		const rightSelect = controls.createEl('select', {
			cls: 'dropdown ami-select',
			attr: { 'aria-label': 'Right config for diff' },
		});
		this.configs.forEach((cfg, idx) => {
			const optL = leftSelect.createEl('option', { text: `Left: ${cfg.label}`, value: String(idx) });
			if (idx === this.leftDiffIndex) optL.selected = true;
			const optR = rightSelect.createEl('option', { text: `Right: ${cfg.label}`, value: String(idx) });
			if (idx === this.rightDiffIndex) optR.selected = true;
		});
		leftSelect.addEventListener('change', () => {
			this.leftDiffIndex = Number.parseInt(leftSelect.value, 10) || 0;
			this.render();
		});
		rightSelect.addEventListener('change', () => {
			this.rightDiffIndex = Number.parseInt(rightSelect.value, 10) || 0;
			this.render();
		});

		const leftCfg = this.configs[this.leftDiffIndex]!;
		const rightCfg = this.configs[this.rightDiffIndex]!;
		const diff = diffMcpConfigs(leftCfg, rightCfg);

		const stats = container.createDiv({ cls: 'ami-stats-grid' });
		this.renderStatCard(stats, 'Added', `+${diff.addedCount}`, 'ok');
		this.renderStatCard(stats, 'Removed', `-${diff.removedCount}`, diff.removedCount > 0 ? 'warn' : 'neutral');
		this.renderStatCard(stats, 'Modified', `~${diff.modifiedCount}`, diff.modifiedCount > 0 ? 'warn' : 'neutral');
		this.renderStatCard(stats, 'Unchanged', String(diff.unchangedCount), 'neutral');
		this.renderStatCard(
			stats,
			'Secret delta',
			diff.secretLeakDelta >= 0 ? `+${diff.secretLeakDelta}` : String(diff.secretLeakDelta),
			diff.secretLeakDelta > 0 ? 'danger' : 'ok',
		);

		const tableWrap = container.createDiv({ cls: 'ami-table-wrap' });
		const table = tableWrap.createEl('table', { cls: 'ami-table' });
		const thead = table.createEl('thead');
		const hr = thead.createEl('tr');
		for (const h of ['Server', 'Status', 'Left', 'Right', 'Field changes']) {
			hr.createEl('th', { text: h });
		}
		const tbody = table.createEl('tbody');
		for (const entry of diff.entries) {
			const tr = tbody.createEl('tr', { cls: `ami-diff-${entry.status}` });
			tr.createEl('td', { cls: 'ami-cell-name', text: entry.name });
			tr.createEl('td', { text: entry.status });
			tr.createEl('td', {
				cls: 'ami-cell-mono',
				text: entry.left ? `${entry.left.transport}: ${entry.left.command ?? entry.left.url ?? ''}` : '(absent)',
			});
			tr.createEl('td', {
				cls: 'ami-cell-mono',
				text: entry.right ? `${entry.right.transport}: ${entry.right.command ?? entry.right.url ?? ''}` : '(absent)',
			});
			const changesTd = tr.createEl('td', { cls: 'ami-cell-mono' });
			if (entry.fieldDiffs.length === 0) {
				if (entry.status === 'added') {
					changesTd.setText(
						entry.envKeysAdded.length > 0
							? `Added server (env: ${entry.envKeysAdded.join(', ')})`
							: 'Added server',
					);
				} else if (entry.status === 'removed') {
					changesTd.setText(
						entry.envKeysRemoved.length > 0
							? `Removed server (env: ${entry.envKeysRemoved.join(', ')})`
							: 'Removed server',
					);
				} else {
					changesTd.setText('No changes');
				}
			} else {
				const list = changesTd.createEl('ul', { cls: 'ami-diff-field-list' });
				for (const fd of entry.fieldDiffs) {
					const li = list.createEl('li');
					li.setText(`${fd.field}: ${fd.leftSummary} -> ${fd.rightSummary}`);
				}
				if (entry.envKeysAdded.length > 0) {
					list.createEl('li', { text: `+env: ${entry.envKeysAdded.join(', ')}` });
				}
				if (entry.envKeysRemoved.length > 0) {
					list.createEl('li', { text: `-env: ${entry.envKeysRemoved.join(', ')}` });
				}
				if (entry.envKeysChanged.length > 0) {
					list.createEl('li', { text: `~env: ${entry.envKeysChanged.join(', ')}` });
				}
			}
		}
	}

	private renderExportTab(container: HTMLElement): void {
		if (!isPro()) {
			this.renderProGateCard(
				container,
				'Inventory, Bases .base catalog, merge exporter, and compliance audit',
				'Generate managed-block Obsidian MCP Server Inventory notes and Bases .base catalogs, export merged redacted or templated configs, and write Markdown or JSON compliance audits.',
			);
			return;
		}

		// 1. Inventory & Bases .base generator
		const invSection = container.createDiv({ cls: 'ami-section' });
		invSection.createEl('h3', { text: 'Obsidian MCP Server Inventory & Bases .base catalog' });
		invSection.createEl('p', {
			cls: 'ami-desc',
			text: `Writes managed-block inventory and server notes under ${this.plugin.settings.inventoryFolder}/ using vault.process (preserving user notes and CRLF/LF).`,
		});
		const hasConfigs = this.configs.length > 0;
		const invBtn = invSection.createEl('button', {
			cls: 'mod-cta',
			text: 'Generate inventory & .base catalog',
		});
		invBtn.type = 'button';
		invBtn.disabled = !hasConfigs;
		invBtn.addEventListener('click', () => {
			void this.plugin.generateInventoryAndBases(this.configs);
		});

		// 2. Merged safe config exporter
		const mergeSection = container.createDiv({ cls: 'ami-section' });
		mergeSection.createEl('h3', { text: 'Merge & export safe config' });
		if (this.configs.length >= 2) {
			const pairRow = mergeSection.createDiv({ cls: 'ami-diff-controls' });
			const leftSelect = pairRow.createEl('select', { cls: 'dropdown ami-select' });
			const rightSelect = pairRow.createEl('select', { cls: 'dropdown ami-select' });
			this.configs.forEach((cfg, idx) => {
				const optL = leftSelect.createEl('option', { text: `Left: ${cfg.label}`, value: String(idx) });
				if (idx === this.leftDiffIndex) optL.selected = true;
				const optR = rightSelect.createEl('option', { text: `Right: ${cfg.label}`, value: String(idx) });
				if (idx === this.rightDiffIndex) optR.selected = true;
			});
			leftSelect.addEventListener('change', () => {
				this.leftDiffIndex = Number.parseInt(leftSelect.value, 10) || 0;
			});
			rightSelect.addEventListener('change', () => {
				this.rightDiffIndex = Number.parseInt(rightSelect.value, 10) || 0;
			});
		}
		const getMergeTargets = (): McpInspectionResult[] => {
			if (this.configs.length >= 2) {
				return [this.configs[this.leftDiffIndex]!, this.configs[this.rightDiffIndex]!];
			}
			return [...this.configs];
		};
		const mergeControls = mergeSection.createDiv({ cls: 'ami-inline-actions' });

		const stratSelect = mergeControls.createEl('select', {
			cls: 'dropdown',
			attr: { 'aria-label': 'Merge conflict strategy' },
		});
		for (const [val, label] of [
			['prefer-right', 'Prefer right config'],
			['prefer-left', 'Prefer left config'],
			['union-rename', 'Keep both (rename)'],
		] as const) {
			const opt = stratSelect.createEl('option', { value: val, text: label });
			if (val === this.mergeStrategy) opt.selected = true;
		}
		stratSelect.addEventListener('change', () => {
			this.mergeStrategy = stratSelect.value as MergeStrategy;
		});

		const modeSelect = mergeControls.createEl('select', {
			cls: 'dropdown',
			attr: { 'aria-label': 'Merge export mode' },
		});
		for (const [val, label] of [
			['redacted', 'Redacted (secrets only)'],
			['templated', 'Templated (all env vars)'],
		] as const) {
			const opt = modeSelect.createEl('option', { value: val, text: label });
			if (val === this.mergeMode) opt.selected = true;
		}
		modeSelect.addEventListener('change', () => {
			this.mergeMode = modeSelect.value as ExportMode;
		});

		const copyMergeBtn = mergeControls.createEl('button', { text: 'Copy merged JSON' });
		copyMergeBtn.type = 'button';
		copyMergeBtn.disabled = !hasConfigs;
		copyMergeBtn.addEventListener('click', () => {
			const merged = mergeMcpConfigs(getMergeTargets(), {
				strategy: this.mergeStrategy,
				mode: this.mergeMode,
			});
			void this.copyText(
				merged.mergedJson,
				`Copied merged config (${merged.totalServers} servers, ${merged.redactedEnvCount} env redacted).`,
			);
		});

		const saveMergeBtn = mergeControls.createEl('button', { text: 'Save merged config to vault' });
		saveMergeBtn.type = 'button';
		saveMergeBtn.disabled = !hasConfigs;
		saveMergeBtn.addEventListener('click', () => {
			const merged = mergeMcpConfigs(getMergeTargets(), {
				strategy: this.mergeStrategy,
				mode: this.mergeMode,
			});
			void this.plugin.writeMergedConfig(merged.mergedJson, this.mergeMode);
		});

		// 3. Compliance audit report
		const auditSection = container.createDiv({ cls: 'ami-section' });
		auditSection.createEl('h3', { text: 'Compliance audit report' });
		const auditActions = auditSection.createDiv({ cls: 'ami-inline-actions' });
		const mdBtn = auditActions.createEl('button', { text: 'Export Markdown audit' });
		mdBtn.type = 'button';
		mdBtn.disabled = !hasConfigs;
		mdBtn.addEventListener('click', () => {
			const diff =
				this.configs.length >= 2
					? diffMcpConfigs(this.configs[this.leftDiffIndex]!, this.configs[this.rightDiffIndex]!)
					: null;
			const md = exportComplianceAuditMarkdown(this.configs, diff, new Date().toISOString());
			void this.plugin.writeAuditReport('md', md);
		});

		const jsonBtn = auditActions.createEl('button', { text: 'Export JSON audit' });
		jsonBtn.type = 'button';
		jsonBtn.disabled = !hasConfigs;
		jsonBtn.addEventListener('click', () => {
			const diff =
				this.configs.length >= 2
					? diffMcpConfigs(this.configs[this.leftDiffIndex]!, this.configs[this.rightDiffIndex]!)
					: null;
			const json = exportComplianceAuditJson(this.configs, diff, new Date().toISOString());
			void this.plugin.writeAuditReport('json', json);
		});
	}

	private renderProGateCard(container: HTMLElement, title: string, desc: string): void {
		const card = container.createDiv({ cls: 'ami-pro-card' });
		card.createEl('h3', { text: title });
		card.createEl('p', { text: desc });
		const actions = card.createDiv({ cls: 'ami-inline-actions' });
		const demoBtn = actions.createEl('button', {
			cls: 'mod-cta',
			text: 'Open interactive demos',
		});
		demoBtn.type = 'button';
		demoBtn.addEventListener('click', () => {
			this.plugin.openWhatPro();
		});
		const proLifetimeBtn = actions.createEl('button', { text: 'Sponsor $29 lifetime' });
		proLifetimeBtn.type = 'button';
		proLifetimeBtn.addEventListener('click', () => {
			window.open(PRO_SPONSOR_CHECKOUT_URL_V2, '_blank', 'noopener,noreferrer');
		});
		const proMonthlyBtn = actions.createEl('button', { text: 'Sponsor $9/mo (cancel anytime)' });
		proMonthlyBtn.type = 'button';
		proMonthlyBtn.addEventListener('click', () => {
			window.open(PRO_MONTHLY_CHECKOUT_URL_V2, '_blank', 'noopener,noreferrer');
		});
	}

	private renderStatCard(
		parent: HTMLElement,
		label: string,
		value: string,
		tone: 'neutral' | 'ok' | 'warn' | 'danger',
	): void {
		const card = parent.createDiv({ cls: `ami-stat-card ami-tone-${tone}` });
		card.createDiv({ cls: 'ami-stat-value', text: value });
		card.createDiv({ cls: 'ami-stat-label', text: label });
	}

	private async copyRedactedActive(): Promise<void> {
		let rawJson: string | null = null;
		if (this.showPasteEditor) {
			rawJson = this.pastedJson;
			this.pastedResult = inspectMcpConfig(this.pastedJson, {
				sourcePath: 'pasted.mcp.json',
				label: 'Pasted JSON',
			});
			this.render();
		} else {
			const active = this.getActiveInspection();
			rawJson = active?.rawJson ?? null;
		}
		if (rawJson === null) return;
		const res = buildRedactedConfigJson(rawJson);
		if (!res.ok) {
			new Notice(`Cannot redact config: ${res.error ?? 'invalid JSON'}`);
			return;
		}
		await this.copyText(
			res.redactedJson,
			`Copied redacted safe config (${res.redactedEnvCount} env keys and ${res.redactedArgCount} args replaced with placeholders).`,
		);
	}

	private async copyText(text: string, successMessage: string): Promise<void> {
		try {
			await navigator.clipboard.writeText(text);
			this.announceStatus(successMessage);
			new Notice(successMessage);
		} catch {
			this.announceStatus('Clipboard copy failed.');
			new Notice('Clipboard copy failed.');
		}
	}
}
