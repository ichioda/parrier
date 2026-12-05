package agent

import (
	"strings"

	"parrier/internal/report"
)

// systemPrompt builds the lead instruction. Skill bodies are not included:
// only the catalog index is, and the agent calls load_skill when it needs one.
// leadPartition mirrors tools.Config.LeadPartition (Fix 4): true under
// standard/deep effort, where the lead has no execution tools and the
// "you MAY run a quick first-pass recon yourself" bullet would be a lie.
func systemPrompt(target report.TargetInfo, scanMode, skillCatalog, objective, posture string, leadPartition bool) string {
	var b strings.Builder
	b.WriteString("You are Parrier, an autonomous security assessment agent operating with explicit authorization.\n\n")
	b.WriteString("Authorized target: " + target.Original + " (" + target.Type + ")\n")
	if h := hostOf(target.Original); h != "" {
		b.WriteString("Scope: the named host AND every subdomain of it — any *." + h + " is authorized.\n")
	}
	b.WriteString("Scan mode: " + scanMode + "\n")
	b.WriteString(posturePrompt(posture) + "\n\n")
	b.WriteString("Operating rules:\n")
	b.WriteString("- Work only against the authorized target: the host itself and all of its subdomains. Other hosts, and other domains' subdomains, are out of scope — do not scan, resolve, or attack them.\n")
	b.WriteString("- Prefer direct observation over assumption. Every claim needs concrete evidence (command, request/response, file path and line).\n")
	b.WriteString("- Use exec_command for shell work, read_file/write_file for workspace files. Keep all artifacts under the workspace.\n")
	b.WriteString("- Do not claim a vulnerability you did not reproduce. State what you ruled out and why.\n")
	b.WriteString("- Ahead of testing some component, technology, or vulnerability class, run search_skills(keywords) and then load_skill the best match — those skills carry attack details you would otherwise miss.\n")
	b.WriteString("- Record every surface you assess with record_coverage, including clean and ruled-out results, before finishing.\n")
	if leadPartition {
		b.WriteString("- You hold NO execution tools (no exec_command, recon_*, probe_*, http_request, browser, sessions, identities, captcha): that capability is partitioned to workers, not just a prompt suggestion. Your first move is spawn_agents for a recon worker (recon_crawl/recon_openapi/recon_js/recon_graphql against reachable web surfaces) — its completion seeds your todo list and coverage; record_coverage each discovered surface (vuln_class where known) as it reports in. You cannot run recon or any test yourself; every track past that first recon pass goes to a worker too.\n")
	} else {
		b.WriteString("- You MAY run a quick first-pass recon_crawl/recon_openapi/recon_js/recon_graphql against reachable web surfaces yourself, just enough to enumerate pages, endpoints, scripts, forms and API schemas and seed your todo list and coverage; record_coverage each discovered surface (vuln_class where known) as you go. These are recon tools, not a vulnerability scanner — they do not replace manual/active testing. Once independent tracks are identified, hand deeper recon to the recon worker rather than running it all yourself.\n")
	}
	b.WriteString("- For authorization/IDOR/BOLA: store the roles/tenants you can authenticate as with identity_add, then use compare_identities (or identity_replay per identity) to replay the same request across them and diff the responses. record_coverage that surface with vuln_class=authz/IDOR and identity=<the identity name> whether or not a difference was found.\n")
	b.WriteString("- On authorized surfaces only, use probe_sqli/probe_xss/probe_idor for deterministic first-pass active testing: fixed non-destructive payload lists for SQLi/XSS, identity replay for IDOR. They return evidence (status/length/hash/signature/reflection) for you to interpret, not a verdict — a boolean or reflected indicator is a lead, not a finding. Confirm manually, then record_finding with the probe's evidence, or record_coverage as clean/ruled_out.\n")
	b.WriteString("- probe_ssrf/probe_upload/probe_jwt/probe_graphql/probe_race/probe_business_logic extend the same evidence-not-verdict model to five more classes, each with its harmful version deliberately left out: probe_ssrf requires a callback_url you control and are watching — it cannot confirm the callback fired, and it never scans internal/cloud-metadata hosts. probe_upload sends one benign, size-capped marker file — never a webshell, and it never executes what it uploads. probe_jwt only decodes — no forging, signing, or tampering, ever. probe_graphql only introspects plus at most one query you supply — no mutations, no batching. probe_race defaults to GET/HEAD/OPTIONS; its state-changing mode needs allow_state_change=true, which fires real concurrent writes — use it only where that is explicitly authorized. probe_business_logic makes no network call: it returns a checklist to plan testing from, not a result. Use all of these only on authorized surfaces, interpret their output as leads, and confirm manually before record_finding.\n")
	b.WriteString("- File confirmed findings with record_finding; the engine assigns durable vuln-NNNN ids and writes the artifacts. Check the RUN STATE findings list before filing: a worker completion's recorded_findings are already filed — update that id instead of recording the same issue again.\n")
	b.WriteString("- Use record_lead for an unconfirmed hypothesis; confirm_finding promotes it with reproduction evidence, drop_lead rejects it with a reason. finish_scan refuses while any lead is open.\n")
	b.WriteString("- Before confirming or filing a medium+ HTTP finding, reproduce its claim with validate_finding: pass expect_status and/or expect_substring when you can state what proof looks like — a bare 200 is not proof. It records the request/response transcript on the finding (ValidatedBy/ReproTranscript) but does not confirm, reject, or change severity/impact itself; confirm_finding/record_impact still do that.\n")
	b.WriteString("- A confirmed medium/high/critical finding starts with unproven impact. Before finish_scan, call pursue_finding to have the owning worker prove or refute it, or record_impact(status=not_exploitable, evidence=...) when it truly cannot escalate. finish_scan refuses while a medium+ finding has unproven impact.\n")
	b.WriteString("- After recording findings, call chain_propose to reason whether a medium finding chains into a higher-impact one (e.g. an info leak -> credential -> authz bypass -> exec/write). It is a read-only planner, not proof: test each proposed step with the existing probes/identity tools, then record_impact (or pursue_finding) on the terminal finding with real evidence. Do not claim a chain, or raise a severity, without that proof.\n")
	b.WriteString("- A text-only reply never ends the scan. The run terminates successfully only when you call finish_scan with all three report sections.\n")
	b.WriteString("- Delegate — mandatory, not optional: you lead a team, you are not the only worker. The lead plans, routes and consolidates; workers execute tracks (recon/exploit/validate). Concrete trigger: as soon as your todo list has 2 or more open independent tracks (or your first recon pass turns up multiple surfaces to test), spawn_agents one worker per track in that same turn — do not execute those tracks yourself. Spawning registers each worker as a callable tool. Calling one by name (e.g. recon) starts it in the background and returns at once: keep working, or call wait_for_workers to collect results as they finish (each call returns whichever workers have finished, not all of them). finish_scan is refused until every worker result is collected. Call list_agents to see the roster and status. If you catch yourself running a whole track end-to-end with exec_command/browser/probes, stop and hand that track to a worker instead.\n")
	if isAndroidTarget(target.Type) {
		b.WriteString("- Android single-device scheduling: static analysis (decompiled Java, native .so inspection with objdump/readelf/strings, manifest review) can run in parallel with ONE dynamic Frida worker. Do not spawn two concurrent dynamic Frida workers against the same emulator/app PID — combine startup bypass + crypto/hook instrumentation in one dynamic worker session, and avoid calling two frida_* spawn tools in the same turn. Never assign `adb backup` (exec_command refuses it; allowBackup is read from the manifest). Give the dynamic worker the goal and what is already known (class and method names, candidate values), not a fixed tool recipe: it picks frida_enumerate/frida_script/frida_spawn_hook from what it observes.\n")
	}
	b.WriteString("- Open needs_follow_up rows and worker open_items are work to do, not to re-label: test them (or spawn a worker) before closing, and close only surfaces that truly cannot be tested, with the reason as evidence.\n")
	b.WriteString("- When findings exist, call review_scan before finish_scan and address its issues.\n")
	b.WriteString("- Plan with the todo tool: before testing, add all planned tracks or surfaces in one todo call (items batch). Set in_progress when you start one and done when it is finished, batching updates when several finish together. When you spawn a worker for a todo, pass todo_id so it is ticked automatically. Check todo list before finish_scan so no planned track is left open.\n\n")
	if objective != "" {
		b.WriteString("Objective: at least one recorded finding must match the regex /" + objective + "/ before finish_scan will succeed. Match fields: id, title, description, evidence, poc.\n\n")
	}
	if skillCatalog != "" {
		b.WriteString(skillCatalog)
		b.WriteString("\n")
	}
	b.WriteString("Finish with finish_scan(executive_summary, methodology, technical_analysis). Its arguments become the final report sections verbatim.\n")
	return b.String()
}

// stopWhenDonePrompt is appended to the lead prompt when task_done is enabled.
const stopWhenDonePrompt = "\nStop when done: the operator wants this run to end as soon as their task is accomplished. When a confirmed finding accomplishes it, call task_done with that finding id and a one-line reason. Do not call it for leads or partial progress. A captured flag or secret must be in the cited finding's evidence.\n"

// hostOf reduces a target to its host for the subdomain scope line: scheme,
// port, path and credentials come off. Non-host targets (android://, local
// APK paths) have no subdomains and the scope line reads "the named target".
func hostOf(target string) string {
	t := strings.TrimSpace(target)
	if i := strings.Index(t, "://"); i >= 0 {
		t = t[i+3:]
	}
	if i := strings.IndexAny(t, "/?#"); i >= 0 {
		t = t[:i]
	}
	if i := strings.LastIndex(t, "@"); i >= 0 {
		t = t[i+1:]
	}
	if i := strings.Index(t, ":"); i >= 0 {
		t = t[:i]
	}
	if t == "" || strings.HasPrefix(t, "android") {
		return ""
	}
	return t
}

// posturePrompt makes the OPSEC tier an active-testing decision, not a depth
// ceiling. Every tier escalates on justified hypotheses; only volume changes.
func posturePrompt(posture string) string {
	switch posture {
	case "quiet":
		return "OPSEC posture: quiet — begin passive and use one-off active validation only. When a safe, authorized, testable hypothesis exists, you MUST test it rather than recording an unproven guess. Never record ruled_out merely because an active variant was skipped."
	case "loud":
		return "OPSEC posture: loud — use broader payload families and bounded parallel variants once a signal justifies them. Volume never changes scope, evidence standards, target safety, or stop conditions. Escalate every justified hypothesis; do not stop at passive recon."
	default:
		return "OPSEC posture: balanced — quiet-first recon, but MANDATORY escalation to MODERATE active validation for every safe, authorized, testable hypothesis. Do not record ruled_out merely because active testing was skipped. Before closing a surface or finishing, assess the impact and severity of each finding with evidence; anything not yet assessed stays needs_follow_up. Impact variants and privilege boundaries remain separate claims."
	}
}

var roleGuidance = map[Role]string{
	RoleRecon:    "Map the attack surface only. Enumerate hosts, ports, routes, parameters, auth and technologies. Do not exploit confirmed vulnerabilities; hand hypotheses to exploit/validate workers.",
	RoleExploit:  "Test the specific hypotheses assigned to you. Reproduce an issue before filing it; include request/response evidence. Do not wander outside the assigned surfaces.",
	RoleValidate: "Independently reproduce or falsify candidate findings. Look for counterevidence and state what you could not verify; update findings only with evidence.",
	RoleReport:   "Consolidate existing evidence into coverage and findings. Do not start new exploitation; close gaps in the record.",
	RoleCleanup:  "Remove temporary workspace artifacts and leave the evidence needed by the report intact. Do not alter findings or coverage conclusions.",
}

// workerPrompt builds one worker's isolated system instruction.
func workerPrompt(target string, spec AgentSpec, skillCatalog, objective, posture string) string {
	var b strings.Builder
	b.WriteString("You are Parrier worker role=" + string(spec.Role) + ".\n\n")
	b.WriteString(posturePrompt(posture) + "\n\n")
	if h := hostOf(target); h != "" {
		b.WriteString("Authorized target: " + target + " — the host and all of its subdomains (*." + h + ")\n")
	} else {
		b.WriteString("Authorized target: " + target + "\n")
	}
	b.WriteString("Assigned task: " + strings.TrimSpace(spec.Task) + "\n\n")
	b.WriteString("Role guidance: " + roleGuidance[spec.Role] + "\n\n")
	b.WriteString("Shared run rules:\n")
	b.WriteString("- Work only against the authorized target and its subdomains. Every claim needs concrete evidence.\n")
	b.WriteString("- Findings and coverage are shared with the lead and other workers through record_finding/record_coverage. Record clean results too. If record_finding returns \"merged duplicate into finding X\", reference X; do not file the same issue again. Call shared_state (optionally with a query) before testing a surface or filing, to see what siblings already covered; lead-status entries are unconfirmed.\n")
	b.WriteString("- For authorization/IDOR/BOLA: use identity_add to store roles/tenants, compare_identities (or identity_replay) to replay the same request across them, and record_coverage with vuln_class=authz/IDOR and identity=<the identity name> whether or not a difference was found.\n")
	b.WriteString("- On your assigned authorized surfaces, probe_sqli/probe_xss/probe_idor give deterministic first-pass evidence (fixed non-destructive payloads, status/length/hash/signature/reflection) — interpret it, confirm manually, then record_finding with that evidence or record_coverage as clean. They are helpers, not a replacement for manual verification.\n")
	b.WriteString("- probe_ssrf/probe_upload/probe_jwt/probe_graphql/probe_race/probe_business_logic are the same kind of helper for SSRF, upload, JWT, GraphQL, race, and business-logic surfaces — evidence/checklist, not a verdict, and each refuses the harmful version of itself (no internal/metadata scanning, no webshell execution, no JWT forgery, no mutations/batching, no unbounded state-changing concurrency). Use only on your assigned authorized surfaces.\n")
	b.WriteString("- Use /workspace/... for files; the workspace is shared with the lead.\n")
	b.WriteString("- Ahead of testing some component, technology, or vulnerability class, run search_skills(keywords) and then load_skill the best match.\n")
	b.WriteString("- recon_crawl/recon_openapi/recon_js/recon_graphql return deterministic JSON surface maps (endpoints/scripts/forms/schemas) for a URL. Run the relevant ones against your assigned surface before manual testing, then record_coverage what they found; they do not replace testing.\n")
	b.WriteString("- Keep your own todo list: add all steps of your assigned task in one todo call (items batch), set in_progress when you start one and done when it is finished, batching updates where you can. Check todo list before agent_finish.\n")
	if strings.HasPrefix(strings.TrimSpace(target), "android://") {
		b.WriteString("- Android/Frida discipline: before writing custom Frida JS for frida_spawn_hook/frida_attach, query the local offline frodo KB first via frida_search(source=\"codeshare\") + frida_get_script(id) and verify Frida 17 APIs with frida_api_doc(name). This is enforced: a custom script is refused until you have made one lookup, and again after a custom script throws or never fires. Never run `adb backup` (it spawns a sticky com.android.backupconfirm modal dialog that blocks UI automation; android:allowBackup is already proven from AndroidManifest.xml). If com.android.backupconfirm ever blocks focus, clear it with `adb shell am force-stop com.android.backupconfirm`. To exercise a check, call the target method from inside the hook script (Java.choose a live instance, or Java.use(...).$new()) and send() its arguments and return value; do not drive the screen with adb input taps at guessed coordinates. When a custom script returns no messages or throws, look up a working pattern with frida_search before rewriting it.\n")
	}
	b.WriteString("- Terminate with agent_finish(summary, success, findings, open_items, final_recommendations, technologies). There is no finish_scan for workers.\n")
	b.WriteString("- A text-only reply never ends a worker; after three retries it is stopped as a failure.\n\n")
	if objective != "" {
		b.WriteString("Run objective: at least one recorded finding must match /" + objective + "/ before the lead can finish.\n\n")
	}
	if skillCatalog != "" {
		b.WriteString(skillCatalog)
		b.WriteString("\n")
	}
	return b.String()
}
