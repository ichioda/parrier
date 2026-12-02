# Report export: future work

Status: not started. Recorded 2026-12-01 after the report-formatting pass
(markdown structure fixes, lint/auto-fix, per-section writing recipes).

Parrier writes Markdown: one `.md` per finding plus `penetration_test_report.md`,
alongside `vulnerabilities.json`/CSV. Clients usually want a branded
PDF or DOCX. This note records the options for that, so the choice is made on
purpose when someone asks for it.

## Recommended: export to SysReptor

[SysReptor](https://github.com/Syslifters/sysreptor) is an open-source pentest
reporting platform (self-hosted or cloud) where findings are written in Markdown
and rendered to PDF through HTML/CSS templates. Exporting to it means:

- Parrier stays a Markdown producer and does not own a PDF engine or templates.
- Users keep their company templates, branding and review workflow in SysReptor.
- Findings already carry the fields SysReptor projects use (title, severity,
  CVSS vector, CWE, description, evidence, impact, remediation, references).

Shape of the work:

1. A `parrier export sysreptor <run-dir>` command (or a report-package writer)
   that maps `vulnerabilities.json` + the three report sections to SysReptor's
   project/finding import JSON.
2. A field-mapping table kept in code and tested with a golden file.
3. Optional: push through SysReptor's API when a URL and token are configured.
   This is an outward-facing upload, so it must be explicit and opt-in.

Prior art: [KonstiJo/pentest-report-skill](https://github.com/KonstiJo/pentest-report-skill)
already renders findings to SysReptor import JSON.

## Alternatives considered

| Option | Output | Cost to us | Notes |
| --- | --- | --- | --- |
| SysReptor import | PDF via the user's SysReptor | Low: a JSON mapping | Recommended; no template upkeep |
| Ghostwriter (GraphQL API) | DOCX/XLSX/PPTX via Jinja2 | Medium | Strong for red teams already on it |
| PwnDoc | DOCX via docxtemplater | Medium | Import format is less documented |
| Pandoc + LaTeX template | PDF | Medium–high | We'd own templates and a TeX dependency (see [4elta/report-generator](https://codeberg.org/4elta/report-generator)) |
| HTML + CSS → PDF (headless Chrome / WeasyPrint) | PDF | High | Full control, full maintenance burden (WriteHat, SysReptor do this internally) |

## Preconditions (done in the formatting pass)

The export is only as good as the Markdown it carries, so it depends on:

- Finding metadata rendered as a table, evidence and PoC in fenced blocks with
  a language tag, and a findings summary table generated from data.
- Model-written sections normalised: report code owns `#`/`##`, model text uses
  `###` and deeper, `None identified.` for empty sections.
- Every written `.md` auto-fixed by a markdownlint-compatible linter.

## Open questions

- Which SysReptor design/template fields are mandatory for import, and how to
  default the ones parrier has no data for (client name, engagement dates).
- Whether leads (unconfirmed findings) export at all, or only as an appendix.
- Screenshots/evidence files: SysReptor stores images separately; parrier's HTTP
  exchange IDs would need to become attachments.
