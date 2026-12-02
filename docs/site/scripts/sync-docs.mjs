// Generates the site pages that come from the project's Markdown sources in
// docs/. The source files stay the single place to edit; the generated pages are
// gitignored and rebuilt on every `dev` and `build`.

import { mkdir, readFile, writeFile } from 'node:fs/promises';
import { dirname, resolve } from 'node:path';

const here = import.meta.dirname;
const repoDocs = resolve(here, '../../');
const contentRoot = resolve(here, '../src/content/docs');

// from: source under docs/. to: page under src/content/docs/.
const pages = [
	{
		from: 'CONTAINER.md',
		to: 'guides/container-runtime.md',
		description: 'How Parrier runs entirely in Docker: topology, networks, mounts, and what the daemon proxy allows.',
	},
	{
		from: 'PRIVACY.md',
		to: 'guides/privacy-gateway.md',
		description: 'The per-run LLM privacy gateway: how target data is tokenized before it reaches a model provider.',
	},
	{
		from: 'EVENTS.md',
		to: 'reference/events.md',
		description: 'The engine-to-orchestrator event and control contract, schema version 2.',
	},
];

for (const page of pages) {
	const source = await readFile(resolve(repoDocs, page.from), 'utf8');
	const lines = source.split('\n');
	const heading = lines.findIndex((line) => line.startsWith('# '));
	if (heading < 0) {
		throw new Error(`${page.from}: no top-level heading to use as the page title`);
	}
	const title = lines[heading].slice(2).trim();
	// Starlight renders the title from frontmatter, so drop the source's H1 to avoid
	// showing it twice.
	const body = [...lines.slice(0, heading), ...lines.slice(heading + 1)].join('\n').replace(/^\s+/, '');
	const frontmatter = [
		'---',
		`title: ${JSON.stringify(title)}`,
		`description: ${JSON.stringify(page.description)}`,
		'---',
		'',
		`<!-- Generated from docs/${page.from} by scripts/sync-docs.mjs. Edit the source, not this file. -->`,
		'',
	].join('\n');
	const target = resolve(contentRoot, page.to);
	await mkdir(dirname(target), { recursive: true });
	await writeFile(target, frontmatter + body);
	console.log(`synced docs/${page.from} -> ${page.to}`);
}
