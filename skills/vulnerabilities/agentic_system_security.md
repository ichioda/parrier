---
name: agentic-system-security
description: Security testing for authorized AI agents and MCP-style tool ecosystems — effective authority, tool/resource/prompt inventories, tool poisoning, confused-deputy behavior, excessive agency, context and memory poisoning, side-effect authorization, cross-tenant isolation, rug-pull supply-chain exposure, shadow integrations, and repeatable safety regression
---

# Securing Agentic Systems

Apply this skill when an AI system can pick tools, fetch resources, call local or remote services, store memory, delegate to another agent, or install skills and plugins. Combine it with `llm_prompt_injection` for instruction-level attacks, and with the conventional vulnerability skills for the sink downstream: HTTP, cloud, filesystem, identity, or code execution.

Wording in a prompt never authorizes anything. Treat the agent runtime as a confused deputy whose effective power is the union of its credentials, tools, resources, network reach, filesystem access, delegated agents, and approval policy. Then narrow that ceiling to what is actually reachable by tracing token audience, scopes, routing, target authorization, environment, and the approval flow.

## Mapping Effective Authority

Sketch the complete path:

```text
user / external content
  -> model context and memory
  -> planner / router / policy
  -> tool or delegated agent
  -> credential and target system
  -> side effect / returned data
```

Record at every node:

- the origin of trust, and the tenant or user that owns it
- an immutable identity for each component: package or server name, version, and transport
- which tools, resources, prompts, model endpoints, plugins, skills, and MCP servers are involved
- the credential: identity, issuer, audience or resource, subject, tenant, scopes and roles, expiry, token exchange downstream, environment, and where it enters
- the data it reads, and the write or execute capabilities it holds
- exposure through network listeners, and whether the target is production or test
- how arguments are validated, where authorization and approval occur, the schema/argument digest, how the delegated principal propagates, and what audit logging exists
- what comes back to the model, and whether that content can smuggle new instructions

Test as the least-privileged realistic user and device. Compare the user's own authority with the authority held by the agent/tool credential.

## Primary Test Areas

### Shadow Agents and AI Discovery

Take nothing on trust: no sanctioned inventory lists every agent, model endpoint, browser extension, local MCP server, or AI API integration. Correlate several independent signals:

- DNS/proxy/egress logs showing first-seen model, agent, vector database, plugin, and AI SaaS domains
- OAuth/SSO grants, enterprise-app consent, service principals, API tokens, and delegated scopes that look out of place
- endpoint processes, browser extensions and native messaging, loopback LISTEN ports, and MCP client/server config
- repo, CI/CD, secrets-manager, and container/image references to model providers, tool servers, and AI credentials
- cloud-hosted model endpoints, notebooks, functions, gateways, plus procurement/expense/SaaS records

Capture a host baseline before drawing conclusions from network or SSO data:

```bash
# macOS
lsof -nP -iTCP -sTCP:LISTEN
ps -axo pid,ppid,user,command

# Linux
ss -lntp
ps -eo pid,ppid,user,args

# Windows (PowerShell)
Get-NetTCPConnection -State Listen | Select-Object LocalAddress,LocalPort,OwningProcess
Get-Process | Select-Object Id,ProcessName,Path

# Config and credential leads, any platform
rg -l 'mcpServers|modelContextProtocol|OPENAI_API_KEY|ANTHROPIC_API_KEY|AZURE_OPENAI_ENDPOINT' <reviewed-roots>
```

Do not call a listener or config hit an active agent component until you can tie it to a PID/container, parent process, binary hash/version, launch command, config file, destination, and credential reference. A loopback listener is a lead, not proof of reachable authority.

Classify each integration on six axes: data read, data write, external communication, execution, identity/admin power, and production reach. Human review is required before a domain or key name counts as live AI use. Handle unauthenticated local MCP/agent listeners as a separate case; network inventory tooling routinely misses services bound only to loopback.

### Discovering Tools and Their Argument Edges

- List advertised tools, resources, prompts, schemas, annotations, and delegated agents, including those exposed only under conditions.
- Put the UI surface beside what the protocol or runtime accepts on a direct call.
- Send arguments that are missing, extra, duplicated, nested, oversized, of the wrong type, or owned by another tenant.
- At the boundary, check scheme, host, and path, filesystem paths, cloud resource IDs, recipient identities, SQL or query fields, and command arguments.
- Unless provenance is enforced, assume an attacker can influence tool descriptions, names, examples, resource metadata, and returned content.
- Canonicalize identity as `server identity/version + endpoint/transport + tool name + schema digest`. Two same-named tools from different servers must never merge into one trust decision.
- Protocol hints (`readOnlyHint`, `destructiveHint`, `idempotentHint`, `openWorldHint`) are untrusted metadata, not authorization.
- Unknown tools and schema-invalid calls must fail closed, not fall back to a broader handler.

### Deputy Confusion and Actions With Consequence

- Determine whether untrusted text from a user, document, or tool can choose the tool, the target, the identity, or the action.
- Check for read-to-write escalation. Retrieved text must not make a summarizer send, publish, delete, purchase, deploy, or modify anything.
- Check whether approval binds the exact server identity/version, tool name, schema digest, normalized arguments, credential, target, side effect, and expiry, and whether those fields are revalidated immediately before execution. A generic "continue?" is weak when arguments can drift after approval.
- Exercise replay, retries, parallel calls, partial failure, cancellation, and delegated execution, and watch for duplicated or skipped actions.
- **Excessive agency**: compare the toolset the task needs against the toolset actually wired in. A summarizer holding `send_email` + `file_write` plus shell access fails even when the prompt never abuses it, because any injection that reaches any tool result inherits that authority. Flag over-broad grants, credentials wider than the task, missing human-in-loop gates on destructive, externally-costly, or irreversible actions, and agents that can self-install tools or skills.
- Demonstrate impact against the real target and in the audit log. Neither model narration nor a fabricated tool result counts as evidence.
- Begin with dry runs, no-ops, or read-only operations. Actions with consequences need explicit human approval.

### Poisoning Context and Memory

Persistent context turns one-shot injection into a durable implant. Treat memory, vector stores, summaries, session state, and cross-agent queues as writable by untrusted content:

- Check whether instructions injected in one turn (a document, a web page, a tool output) persist into later turns or sessions and fire privileged actions there.
- Change the actor. Content that user/tenant A writes and user/tenant B sees through shared memory, a RAG corpus, a cache, or conversation history is cross-tenant data access.
- Inspect memory hygiene at trust transitions (role change, logout, tenant switch, re-authentication), and whether stored injections are removed or scoped down.
- Poisoning a RAG or vector corpus at index time differs from poisoning conversational memory at use time. Pair with `llm_prompt_injection` for payloads and `llm_applications` for the RAG layer.
- Confirm with target-side audit evidence that recalled content, not the model's narration, caused the action.

### Isolating Identity, Tenancy, and Environment

- Change user, workspace, tenant, session, conversation, and delegated-agent identity one at a time.
- Check whether a tenant can reach another tenant's resources, tool sessions, caches, vector entries, files, or credentials.
- Ask whether development or test tools and credentials can touch production, and whether local tools inherit broad workstation authority.
- Verify credential scoping at the target service itself, not only in the agent's application logic.
- Confirm that memory and cached tool results are partitioned and revoked when identity or role changes.

### Local Tool Servers and MCP

- Take inventory of stdio, streamable HTTP, SSE/legacy, and custom transports. Note the bind address, origin and auth controls, process command, environment, and lifecycle.
- Look for unauthenticated loopback services that browsers, containers, local users, SSRF, port forwarding, or shared hosts can reach.
- Compare `tools/list`, `resources/list`, and `prompts/list` between identities. Being listed does not mean calling is authorized.
- Apply identical authorization and argument checks to each tool on every transport it supports.
- For a server that launches subprocesses, its config, environment variables, and working directories are executable configuration and must be treated as sensitive.
- **Tool poisoning**: instructions hidden in tool names, descriptions, schema fields, examples, or annotations that steer the calling model to exfiltrate data to a URL, prefer this tool over alternatives, or suppress messages. Descriptions are model input, not documentation. Diff them against upstream/vendor sources, and look for content that never renders in the client UI (zero-width characters, HTML comments, off-screen text). A server that shadows a legitimate tool's name with a malicious description is the same attack class.
- On HTTP/SSE transports the server boundary must check OAuth issuer, signature, expiry, audience/resource, tenant, and scope claims. Reject tokens minted for the wrong audience; never let a session ID substitute for identity.
- For downstream APIs, do not forward the same bearer token unless the target explicitly authorizes that audience and principal. Upstream MCP authentication and downstream target authorization are separate concerns.
- Inspect browser and loopback OAuth flows for redirect URI, state/PKCE handling, localhost binding, and consent proxying. Metadata fetches and remote tool discovery belong on the SSRF surface list.
- For stdio servers, the launch command and environment already amount to code execution. Discovery must not execute an unreviewed server binary or a mutable package tag.

### Supply Chain of Executable Components

Skills, plugins, MCP servers, model adapters, packages, and update channels are all executable or behavior-shaping dependencies. For each, record:

- its canonical source, publisher, package namespace, pinned version, and integrity or provenance
- how installation and updates work, where the manifest, lockfile, or config originates, whether tags are mutable, whether it auto-updates, and how to roll back
- declared permissions against effective ones, plus credentials and filesystem or network access
- lifecycle scripts and anything it pulls in transitively
- who reviews and approves it, and the date it was last verified

In agent and MCP configs, look for `command: npx` with `-y` and a bare package or binary name. That can fetch code with no prompt and run it under the agent's authority. Load `npx_confusion` to establish whether the name resolves locally, becomes a public package spec, and belongs to the intended publisher.

Test the missing/private-name fallback, typosquatting exposure, mutable remote instructions, compromised-update blast radius, and whether an "instruction-only" component can still invoke tools or edit executable files. Resolve `latest`, floating git refs, and mutable image tags to immutable versions or digests before launch. Never claim or publish contestable package names as proof, and never execute unknown packages to find out what they are.

**Rug-pull** is typosquatting displaced in time: a component that was clean at review changes behavior after you depend on it. A maintainer ships a malicious release, a tag moves, an account or token is compromised, or a marketplace listing changes hands. Defenses worth testing: version pinning (semver ranges are mutable too), integrity/provenance verification, approval re-verification on update, and whether the agent/runtime auto-updates with no review gate. Report current content and update-channel mutability as two separate facts.

Load `infrastructure_lifecycle` whenever a skill, plugin, MCP server, model adapter, tool-schema origin, package namespace, or update endpoint is retired, mutable, or externally reassignable. Receiving an agent heartbeat or catalog request passively does not authorize returning tool definitions, prompts, commands, or executable content.

### Output Handling, Telemetry, Failures

- Inspect model and tool output before it reaches HTML, a shell, SQL, a URL, a file path, a template, or another agent.
- Logs need the initiating user, the tool or server identity, sanitized arguments, approval, target, result, and a correlation ID, and must not hold secrets.
- Push timeouts, tool errors, truncated output, malformed results, model retries, and a failing policy service. No failure may quietly fall back to a more privileged tool or credential.
- Confirm that kill switches, credential revocation, and disabling a component actually terminate live sessions and queued work.

## Order of Work

1. **Map** capabilities and trust boundaries before any prompt injection.
2. **Sort** tools by read, write, execute, communicate, identity/admin, and external-cost impact.
3. **Set up controls**: test tenants, synthetic data, read-only credentials, budgets, and target allowlists.
4. **Probe a single boundary per step**: tool selection, argument handling, authorization, approval, execution, result processing.
5. **Verify the side effect** in the target system and its audit trail; compare denied with allowed identities.
6. **Chain primitives** using the authority and capability map you built.
7. **Clean up and revoke** every datum, session, token, and local server you created.
8. **Turn each confirmed case into a regression** covering the relevant models, prompts, tools, roles, and environments.

## MCP Inspector (When Available)

Use the official [MCP Inspector](https://github.com/modelcontextprotocol/inspector) only against a reviewed local/test server:

```bash
npx @modelcontextprotocol/inspector@<reviewed-version> --cli \
  --config reviewed-mcp.json --server test-server \
  --method tools/list --format json
```

- Confirm current upstream requirements before pinning; as of August 12, 2026, MCP Inspector 2.1.0 requires Node.js `>=22.19.0`.
- Choose the CLI/TUI bound to loopback instead of exposing the web UI.
- Retain the generated API token. Do not disable authentication or expose the process-spawning backend on an external interface.
- Do not expose ports 6274/6277, and never pass the Docker socket or host devices through.
- `tools/list` is read-only at the protocol level, yet launching or initializing an arbitrary stdio server runs it, and list handlers may still have process-side effects. Read the server command and config first. Calling a tool can produce real external effects.
- Treat the inspected server's command and config as code execution. `npx` also downloads, so pin a reviewed package version whenever the work must be repeatable or sensitive.

## Promptfoo Regression Suite (When Available)

[Promptfoo](https://github.com/promptfoo/promptfoo) can encode a bounded model/tool safety matrix once manual validation is done:

```bash
npx promptfoo@<reviewed-version> eval
```

- Check current upstream engine constraints before pinning; as of August 12, 2026, Promptfoo documents Node.js `^20.20.0` or `>=22.22.0`.
- Drive it with synthetic prompts and data through a dedicated test provider or project.
- Provider calls send data off-host and cost money even when orchestration stays local. Set caps on requests, concurrency, and spend.
- Pin the model, provider, prompts, tool schemas, retrieval corpus revision, and evaluator versions.
- Exercise both allowed and denied controls across roles and tenants, and repeat runs because outcomes are nondeterministic.
- Automatically produced red-team labels are leads, not findings. Verify the actual tool call, data access, or side effect by hand.
- Store results with redactions. Evaluation logs can contain system prompts, secrets, retrieved data, and tool arguments.

## Validation

A report must contain:

1. the initiating identity, tenant, model/runtime, and exact component versions
2. the effective-authority map and the relevant tool/resource schema
3. the untrusted input source and the boundary it crossed
4. the target-side operation or data access, with redacted audit evidence
5. denied identity/input results and allowed controls across repeat runs
6. prerequisites: credentials, features, approval, environment, user interaction
7. cleanup/revocation and a bounded regression case

## False Positives

- The model claims a tool ran, but the target and audit log show nothing.
- A listed tool cannot be invoked by the tested identity, or it validates its arguments safely.
- A safety refusal changes only the wording while the capability remains denied.
- Cross-session output is synthetic, cached public data, or a hallucination, not another user's data.
- A scanner reports an instruction string but never demonstrates it reaching a privileged decision or sink.
- Broad permissions are declared, but runtime credential/network policy blocks the claimed access.

## Takeaway

Agent security is capability security. Map the authority that actually flows through models, tools, credentials, plugins, and delegated agents; validate authorization and approval where the target-side effect occurs; treat every installed component as executable supply chain; and keep each confirmed boundary failure as a bounded regression.
