import { browser, expect } from '@wdio/globals';
import { pluginId, reloadPlugin } from './load';

describe(`${pluginId} smoke test`, function () {
	it('is enabled and reloads with no console errors', async function () {
		const state = await reloadPlugin(pluginId);
		expect(state).toEqual({ enabled: true, reloaded: true, errors: [] });
	});

	it('opens the MCP Config Inspector modal, parses vault configs, detects secret leaks, and inspects pasted JSON', async function () {
		await browser.executeObsidianCommand(`${pluginId}:open-mcp-inspector`);
		await browser.waitUntil(
			async () =>
				browser.execute(
					() => document.querySelectorAll('.ami-server-row').length > 0,
				),
			{ timeout: 10000, timeoutMsg: 'MCP Inspector modal did not render discovered servers' },
		);

		const initial = await browser.execute(() => {
			const servers = [...document.querySelectorAll('.ami-server-row')].map(
				(el) => (el as HTMLElement).dataset.amiServer ?? '',
			);
			const issueCodes = [...document.querySelectorAll('.ami-issue-item')].map(
				(el) => (el as HTMLElement).dataset.amiIssueCode ?? '',
			);
			const configCount = document.querySelectorAll('select[data-ami-select="config"] option').length;
			return { servers, issueCodes, configCount };
		});

		expect(initial.configCount).toBeGreaterThanOrEqual(2);
		expect(initial.servers).toContain('filesystem');
		expect(initial.servers).toContain('github');
		expect(initial.servers).toContain('linear');
		expect(initial.issueCodes).toContain('secret-leak-env');

		// Toggle Paste JSON editor and verify duplicate key detection live
		await browser.execute(() => {
			const btn = document.querySelector(
				'button[data-ami-action="toggle-paste"]',
			) as HTMLButtonElement | null;
			btn?.click();
		});

		await browser.waitUntil(
			async () =>
				browser.execute(() => document.querySelector('textarea[data-ami-input="paste-json"]') !== null),
			{ timeout: 10000, timeoutMsg: 'Paste JSON textarea did not appear' },
		);

		await browser.execute(() => {
			const ta = document.querySelector(
				'textarea[data-ami-input="paste-json"]',
			) as HTMLTextAreaElement;
			ta.value = `{
  "mcpServers": {
    "dup": { "command": "npx" },
    "dup": { "command": "node" }
  }
}`;
			const parseBtn = document.querySelector(
				'button[data-ami-action="inspect-pasted"]',
			) as HTMLButtonElement;
			parseBtn.click();
		});

		const pastedState = await browser.execute(() => {
			const codes = [...document.querySelectorAll('.ami-issue-item')].map(
				(el) => (el as HTMLElement).dataset.amiIssueCode ?? '',
			);
			return { codes };
		});
		expect(pastedState.codes).toContain('duplicate-server-key');

		await browser.executeObsidian(({ app }) => {
			const p = (
				app as unknown as {
					plugins: { plugins: Record<string, { closeActiveModal?: () => void }> };
				}
			).plugins.plugins['agent-mcp-inspector'];
			p?.closeActiveModal?.();
		});
	});

	it('opens the real Settings tab with no console errors and opens the interactive What pro adds modal', async function () {
		const result = await browser.executeObsidian(async ({ app }, id) => {
			const errs: string[] = [];
			const original = console.error;
			console.error = (...args: unknown[]) => {
				errs.push(args.map(String).join(' '));
				original(...args);
			};
			const setting = (
				app as unknown as {
					setting: { open(): void; openTabById(tabId: string): void; close(): void };
				}
			).setting;
			(app.vault as unknown as { setConfig(k: string, v: unknown): void }).setConfig(
				'settingsPopoutWindow',
				false,
			);
			try {
				setting.open();
				setting.openTabById(id);
				await new Promise((r) => setTimeout(r, 500));
				const names = [...document.querySelectorAll('.modal-container .setting-item-name')].map(
					(e) => e.textContent ?? '',
				);
				return {
					errs,
					hasScanSnippets: names.includes('Scan Markdown JSON snippets'),
					hasInventoryFolder: names.includes('Inventory folder'),
					hasBasesToggle: names.includes('Generate Bases .base catalog'),
					hasWhatPro: names.includes('What pro adds'),
				};
			} finally {
				setting.close();
				console.error = original;
			}
		}, pluginId);

		expect(result).toEqual({
			errs: [],
			hasScanSnippets: true,
			hasInventoryFolder: true,
			hasBasesToggle: true,
			hasWhatPro: true,
		});

		await browser.executeObsidianCommand(`${pluginId}:open-what-pro`);
		await browser.waitUntil(
			async () => browser.execute(() => document.querySelector('.ami-what-pro-modal') !== null),
			{ timeout: 10000, timeoutMsg: 'What pro adds modal did not open' },
		);

		await browser.executeObsidian(({ app }) => {
			const p = (
				app as unknown as {
					plugins: { plugins: Record<string, { closeActiveModal?: () => void }> };
				}
			).plugins.plugins['agent-mcp-inspector'];
			p?.closeActiveModal?.();
		});
	});
});
