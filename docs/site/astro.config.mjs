// @ts-check
import { defineConfig } from 'astro/config';
import starlight from '@astrojs/starlight';

export default defineConfig({
	site: 'https://parrier.udp.re',
	integrations: [
		starlight({
			title: 'Parrier',
			description: 'Autonomous black-box AI pentester for authorized engagements.',
			logo: {
				dark: './src/assets/mark-dark.svg',
				light: './src/assets/mark-light.svg',
				alt: 'Parrier',
			},
			favicon: '/favicon.svg',
			social: [{ icon: 'github', label: 'GitHub', href: 'https://github.com/ichioda/parrier' }],
			customCss: [
				'@fontsource-variable/inter',
				'@fontsource-variable/inter-tight',
				'@fontsource-variable/jetbrains-mono',
				'./src/styles/theme.css',
			],
			expressiveCode: {
				themes: ['github-dark-default', 'github-light-default'],
				styleOverrides: {
					borderRadius: '0.5rem',
					codeFontFamily: "'JetBrains Mono Variable', ui-monospace, monospace",
				},
			},
			sidebar: [
				{
					label: 'Start',
					items: [
						{ label: 'Quick start', slug: 'start/quick-start' },
						{ label: 'Models and providers', slug: 'start/models' },
						{ label: 'How it works', slug: 'start/how-it-works' },
					],
				},
				{
					label: 'Guides',
					items: [
						{ label: 'Console', slug: 'guides/console' },
						{ label: 'Command line', slug: 'guides/command-line' },
						{ label: 'Android', slug: 'guides/android' },
						{ label: 'Proxy pool', slug: 'guides/proxy-pool' },
						{ label: 'Scope and safety', slug: 'guides/safety' },
						{ label: 'Container runtime', slug: 'guides/container-runtime' },
						{ label: 'Privacy gateway', slug: 'guides/privacy-gateway' },
					],
				},
				{
					label: 'Reference',
					items: [
						{ label: 'Configuration', slug: 'reference/configuration' },
						{ label: 'Run output', slug: 'reference/output' },
						{ label: 'Events', slug: 'reference/events' },
						{ label: 'Runtime architecture', slug: 'reference/runtime' },
					],
				},
			],
		}),
	],
});
