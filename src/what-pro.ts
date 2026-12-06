// Interactive "What pro adds" modal with live pure-TS demos.
import { Modal, Setting, type App } from 'obsidian';
import {
	diffMcpConfigs,
	exportComplianceAuditJson,
	exportComplianceAuditMarkdown,
	inspectMcpConfig,
	mergeMcpConfigs,
	renderBasesCatalogFile,
	renderInventoryNote,
} from './mcp-inspector-core';
import { isPro, PRO_UI } from './pro';
import { PRO_MONTHLY_CHECKOUT_URL_V2, PRO_SPONSOR_CHECKOUT_URL_V2 } from './license/github';

interface DemoItem {
	readonly id: string;
	readonly title: string;
	readonly summary: string;
	readonly render: (el: HTMLElement) => void;
}

const DEMO_CLAUDE_JSON = JSON.stringify(
	{
		mcpServers: {
			filesystem: {
				command: 'npx',
				args: ['-y', '@modelcontextprotocol/server-filesystem', '/Users/demo/vault'],
			},
			github: {
				command: 'npx',
				args: ['-y', '@modelcontextprotocol/server-github'],
				env: {
					GITHUB_PERSONAL_ACCESS_TOKEN: 'ghp_' + '1234567890abcdefghij1234567890abcd',
				},
			},
			postgres: {
				command: 'npx',
				args: ['-y', '@modelcontextprotocol/server-postgres', 'postgres://user:pass1234@localhost/app'],
			},
		},
	},
	null,
	2,
);

const DEMO_CURSOR_JSON = JSON.stringify(
	{
		mcpServers: {
			filesystem: {
				command: 'npx',
				args: ['-y', '@modelcontextprotocol/server-filesystem', '/Users/demo/workspace'],
			},
			github: {
				command: 'npx',
				args: ['-y', '@modelcontextprotocol/server-github'],
				env: {
					GITHUB_PERSONAL_ACCESS_TOKEN: '${GITHUB_PERSONAL_ACCESS_TOKEN}',
				},
			},
			docs: {
				type: 'streamable-http',
				url: 'http://localhost:3333/mcp',
			},
		},
	},
	null,
	2,
);

function buildDemoData() {
	const claude = inspectMcpConfig(DEMO_CLAUDE_JSON, {
		sourcePath: 'claude_desktop_config.json',
		label: 'claude_desktop_config.json',
	});
	const cursor = inspectMcpConfig(DEMO_CURSOR_JSON, {
		sourcePath: '.cursor/mcp.json',
		label: '.cursor/mcp.json',
	});
	const diff = diffMcpConfigs(claude, cursor);
	return { claude, cursor, diff };
}

function createDemoItems(): DemoItem[] {
	return [
		{
			id: 'cross-client-diff',
			title: 'Cross-client diff',
			summary:
				'Compare Claude Desktop, Cursor, and project .mcp.json side-by-side to catch added, removed, or drifted servers and secret-leak deltas.',
			render: (el) => {
				const { diff } = buildDemoData();
				const lines = [
					`Left:  ${diff.leftLabel} (${diff.leftClient})`,
					`Right: ${diff.rightLabel} (${diff.rightClient})`,
					`Summary: +${diff.addedCount} added, -${diff.removedCount} removed, ~${diff.modifiedCount} modified, ${diff.unchangedCount} unchanged`,
					`Secret leak delta: ${diff.leftSecretLeaks} -> ${diff.rightSecretLeaks} (${diff.secretLeakDelta})`,
					'',
					...diff.entries.map((e) => {
						const details =
							e.fieldDiffs.length > 0
								? ` [${e.fieldDiffs.map((f) => f.field).join(', ')}]`
								: '';
						return `  ${e.status.toUpperCase().padEnd(9)} ${e.name}${details}`;
					}),
				];
				el.createEl('pre', { cls: 'ami-demo-pre', text: lines.join('\n') });
			},
		},
		{
			id: 'inventory-and-bases',
			title: 'Inventory & Bases .base catalog',
			summary:
				'Generate structured Obsidian MCP Server Inventory notes using vault.process managed blocks (preserving user notes and CRLF/LF) plus a ready-to-open Bases .base table view.',
			render: (el) => {
				const { claude, cursor } = buildDemoData();
				const inv = renderInventoryNote(null, [claude, cursor], '2026-11-27T09:00:00.000Z');
				const baseYaml = renderBasesCatalogFile('MCP-Inventory/Servers');
				el.createEl('pre', {
					cls: 'ami-demo-pre',
					text: `--- MCP-Inventory/MCP-Server-Inventory.md ---\n${inv.split('\n').slice(0, 18).join('\n')}\n...\n\n--- MCP-Inventory/MCP-Servers.base ---\n${baseYaml}`,
				});
			},
		},
		{
			id: 'merge-exporter',
			title: 'Merged safe config exporter',
			summary:
				'Merge servers from multiple clients with deterministic conflict resolution and export a redacted or fully templated ${ENV_VAR} config.',
			render: (el) => {
				const { claude, cursor } = buildDemoData();
				const merged = mergeMcpConfigs([claude, cursor], {
					strategy: 'prefer-right',
					mode: 'templated',
				});
				el.createEl('pre', {
					cls: 'ami-demo-pre',
					text: `Servers merged: ${merged.totalServers} | Conflicts resolved: ${merged.conflictsResolved} | Redacted env/args: ${merged.redactedEnvCount}/${merged.redactedArgCount}\n\n${merged.mergedJson}`,
				});
			},
		},
		{
			id: 'compliance-audit',
			title: 'Compliance audit report',
			summary:
				'Export Markdown or JSON compliance audit reports summarizing every schema issue, masked secret finding, and cross-client drift without leaking raw secrets.',
			render: (el) => {
				const { claude, cursor, diff } = buildDemoData();
				const md = exportComplianceAuditMarkdown([claude, cursor], diff, '2026-11-27T09:00:00.000Z');
				const json = exportComplianceAuditJson([claude, cursor], diff, '2026-11-27T09:00:00.000Z');
				el.createEl('pre', {
					cls: 'ami-demo-pre',
					text: `--- Markdown audit excerpt ---\n${md.split('\n').slice(0, 14).join('\n')}\n...\n\n--- JSON audit excerpt ---\n${json.split('\n').slice(0, 12).join('\n')}\n...`,
				});
			},
		},
	];
}

export class WhatProModal extends Modal {
	private activeDemoId = 'cross-client-diff';
	private onCloseCallback: (() => void) | null;

	constructor(app: App, onCloseCallback?: () => void) {
		super(app);
		this.onCloseCallback = onCloseCallback ?? null;
	}

	onOpen(): void {
		const { contentEl, modalEl } = this;
		modalEl.addClass('ami-what-pro-shell');
		contentEl.empty();
		contentEl.addClass('ami-what-pro-modal');

		contentEl.createEl('h2', { text: 'What pro adds to agent mcp inspector' });
		contentEl.createEl('p', {
			cls: 'ami-what-pro-summary',
			text: PRO_UI.proSummary,
		});

		const statusEl = contentEl.createDiv({ cls: 'ami-what-pro-status' });
		statusEl.setText(
			isPro()
				? 'Pro is active on this device. Cross-client diff, inventory generation, merged config export, and compliance audits are unlocked.'
				: `${PRO_UI.priceText} Try the live local demos below without signing in.`,
		);

		const demos = createDemoItems();
		const tabBar = contentEl.createDiv({
			cls: 'ami-tab-bar',
			attr: { role: 'tablist', 'aria-label': 'Pro feature demos' },
		});
		const demoDesc = contentEl.createEl('p', { cls: 'ami-demo-desc' });
		const demoBody = contentEl.createDiv({
			cls: 'ami-demo-body',
			attr: { role: 'tabpanel', 'aria-live': 'polite' },
		});

		const renderActive = (focusId?: string): void => {
			tabBar.empty();
			demos.forEach((demo, idx) => {
				const isSelected = demo.id === this.activeDemoId;
				const btn = tabBar.createEl('button', {
					cls: `ami-tab-btn${isSelected ? ' is-active' : ''}`,
					text: demo.title,
					attr: {
						role: 'tab',
						'aria-selected': String(isSelected),
					},
				});
				btn.type = 'button';
				btn.tabIndex = isSelected ? 0 : -1;
				btn.dataset.amiDemoTab = demo.id;
				btn.addEventListener('click', () => {
					this.activeDemoId = demo.id;
					renderActive();
				});
				btn.addEventListener('keydown', (evt: KeyboardEvent) => {
					let nextIdx: number | null = null;
					if (evt.key === 'ArrowRight') nextIdx = (idx + 1) % demos.length;
					else if (evt.key === 'ArrowLeft') nextIdx = (idx - 1 + demos.length) % demos.length;
					else if (evt.key === 'Home') nextIdx = 0;
					else if (evt.key === 'End') nextIdx = demos.length - 1;
					if (nextIdx !== null) {
						evt.preventDefault();
						const target = demos[nextIdx]!;
						this.activeDemoId = target.id;
						renderActive(target.id);
					}
				});
			});

			const current = demos.find((d) => d.id === this.activeDemoId) ?? demos[0]!;
			demoDesc.setText(current.summary);
			demoBody.empty();
			current.render(demoBody);
			if (focusId) {
				tabBar.querySelector<HTMLButtonElement>(`[data-ami-demo-tab="${focusId}"]`)?.focus();
			}
		};

		renderActive();

		const footer = contentEl.createDiv({ cls: 'ami-what-pro-footer' });
		new Setting(footer)
			.setName('Unlock pro features')
			.setDesc('Free config parsing, schema and secret-leak checks, and copy redacted safe config work forever with no account.')
			.addButton((btn) =>
				btn
					.setButtonText('Sponsor $29 lifetime')
					.setCta()
					.onClick(() => {
						window.open(PRO_SPONSOR_CHECKOUT_URL_V2, '_blank', 'noopener,noreferrer');
					}),
			)
			.addButton((btn) =>
				btn.setButtonText('Sponsor $9/mo (cancel anytime)').onClick(() => {
					window.open(PRO_MONTHLY_CHECKOUT_URL_V2, '_blank', 'noopener,noreferrer');
				}),
			)
			.addButton((btn) =>
				btn.setButtonText('Close').onClick(() => {
					this.close();
				}),
			);
	}

	onClose(): void {
		this.modalEl.removeClass('ami-what-pro-shell');
		this.contentEl.removeClass('ami-what-pro-modal');
		this.contentEl.empty();
		this.onCloseCallback?.();
	}
}
