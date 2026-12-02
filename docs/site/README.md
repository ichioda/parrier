# Parrier documentation site

Astro Starlight site for the Parrier docs. The pages under
`src/content/docs/guides/` and `src/content/docs/reference/` are generated from
the Markdown files in `docs/` by `scripts/sync-docs.mjs` on every `dev` and
`build`.

## Commands

```bash
npm install
npm run sync     # regenerate pages from ../../docs
npm run dev      # local server at http://localhost:4321
npm run build    # static build in dist/
npm run preview  # preview the built site
```

Edit the source documents in `docs/`, not the generated pages.
