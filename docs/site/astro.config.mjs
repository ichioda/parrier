// @ts-check
import { defineConfig } from 'astro/config';
import starlight from '@astrojs/starlight';

export default defineConfig({
	integrations: [
		starlight({
			title: 'Parrier',
			sidebar: [
				{
					label: 'Guides',
					items: [
						{ label: 'Container runtime', slug: 'guides/container-runtime' },
						{ label: 'Privacy gateway', slug: 'guides/privacy-gateway' },
					],
				},
				{
					label: 'Reference',
					items: [{ label: 'Events', slug: 'reference/events' }],
				},
			],
		}),
	],
});
