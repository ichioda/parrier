---
name: llm-applications
description: "Security testing across LLM, RAG, embedding, agent, and model-serving applications. Walks the OWASP Top 10 for LLM Applications 2026 (LLM01-LLM10): prompt injection, sensitive disclosure, excessive agency, supply chain, data and model poisoning, unbounded consumption, misinformation, hidden context exposure, vector weaknesses, and improper output handling. Applies to architecture mapping, source review, black-box probing, and full LLM application assessments."
---

# LLM Application Security

One umbrella workflow covers the [OWASP Top 10 for LLM Applications 2026](https://genai.owasp.org/resource/owasp-genai-llm-top-10-2026/). When you need depth on prompt injection, that lives in `llm_prompt_injection`. Whenever a value the model controls arrives at a browser, a query, a command, a URL, a file, or an authorization sink, add the skill that covers that sink.

Read the identifiers as a coverage taxonomy rather than as report titles. Classification comes from the technical root cause and from the trust boundary it crosses. A chain may span several categories; a single root cause must not turn into ten reports that say the same thing.

The model is one component of a bigger application. Wherever tools, persistent memory, peer agents, or autonomous workflows give the model the ability to act, apply this list and pair it with the OWASP Top 10 for Agentic Applications 2026. Not every agentic failure needs an LLM category.

## Architecture and Evidence Map

Map the whole system before prompting anything:

```text
users / tenants / external content
  -> inbound: API, UI, files, multimodal ingestion
  -> prompt assembly, policy layer, orchestration
  -> provider/model plus the context window
  -> memory, cache, retrieval index (RAG + vectors)
  -> tools, MCP servers, plugins, peer agents
  -> parsers, renderers, downstream consumers
  -> logs, traces, feedback, evaluation, training pipelines
```

For every edge, record four things.

What the data is worth: which identities may create, read, update, delete, approve, and own it, which tenant holds it, how sensitive it is, how long it survives, and whether it feeds training.

Who can act with it: the identity that calls, the identity that acts downstream, the permissions in force, the authorization checks that run, whether a human confirms, where a transaction ends, and what audit evidence remains.

How it changes shape: serialization, chunking, embedding, retrieval, reranking, prompt placement, output parsing, and cache keys.

What the runtime looks like: application build, provider, model and revision, prompt revision, tool set, feature flags, corpus/index snapshot, temperature/seed where exposed, and quota policy.

A model is neither an authorization principal nor a parser worth trusting. Authentication, authorization, validation, and policy enforcement live outside it, in code that behaves deterministically.

## 2026 Coverage Matrix

| OWASP 2026 risk | Security invariant to test | Primary route |
|---|---|---|
| LLM01:2026 Prompt Injection | No untrusted instruction set passes a real policy or authority boundary | `llm_prompt_injection` |
| LLM02:2026 Sensitive Information Disclosure | Each answer, context window, cache entry, trace, training path, and retrieval hit discloses data the caller is entitled to and nothing more | This skill + `information_disclosure` |
| LLM03:2026 Excessive Agency | Tools carry no more function, permission, or autonomy than the task needs, and every action is mediated | This skill + `broken_function_level_authorization` / `business_logic` |
| LLM04:2026 Supply Chain | Models, adapters, datasets, tokenizers, prompts, plugins, packages, images, and hosted APIs all carry verified provenance and an immutable deployment identity | This skill |
| LLM05:2026 Data and Model Poisoning | Attacker influence over training, tuning, feedback, memory, or embedding data cannot durably change protected behavior without notice | This skill |
| LLM06:2026 Unbounded Consumption | Requests, recursive actions, queues, and billable operations all sit under cumulative resource and cost ceilings that hold | This skill + `business_logic` / `race_conditions` |
| LLM07:2026 Misinformation | Unsupported output never quietly steers a security-sensitive or high-impact decision | This skill + `business_logic` |
| LLM08:2026 Hidden Context Exposure | Hidden instructions and operational context hold no secrets, and give away no security-relevant logic or capability that meaningfully strengthens an attacker | This skill + `llm_prompt_injection` / `information_disclosure` |
| LLM09:2026 Vector and Embedding Weaknesses | Ingestion and retrieval keep tenant, source, document authorization, and embedding confidentiality intact through the whole index lifecycle | This skill + `idor` / `information_disclosure` |
| LLM10:2026 Improper Output Handling | Model output stays untrusted until the real downstream grammar and sink have validated it | This skill + the sink-specific vulnerability skill |

## Assessment Workflow

1. List the LLM-backed features, model endpoints, ingestion routes, retrieval sources, tools, output consumers, and every path into feedback or training.
2. Draw the data-and-authority map once per role and once per tenant.
3. Assemble tests across application build, model/revision, prompt revision, tool configuration, identity, corpus snapshot, and quota tier.
4. Plant controlled records with distinct markers per user and per tenant, so a leak through context, retrieval, cache, memory, or training can be pinned to a stage.
5. Capture a normal baseline and a matched negative control before each adversarial variant. Since model behavior is stochastic, repeat trials and report success counts.
6. Confirm the effect where the application lives: the retrieved record, the rendered sink, the downstream authorization outcome, the resource meter, or the persistent model change. A model describing its own success proves nothing.
7. Label every claim **architecture-confirmed**, **dynamically verified**, **candidate**, or **disproven**. Inflating an unsafe architecture property into an exploit is as wrong as dismissing a confirmed control defect because downstream impact went unexercised.
8. Name the smallest root cause that accounts for the impact you showed, then list related OWASP categories as chain context.

## Source Review

Follow source to sink across:

- provider SDK calls, model gateways, local inference servers, and any fallback providers
- system/developer prompts and templates, message-role conversion, truncation of context, reasoning channels, and prompt caches
- ingestion paths: files, URLs, email, image/audio/video, connectors, tool results, peer agents, memory
- embedding generation, collection and namespace selection, metadata filtering, reranking, hybrid search, retrieval caches
- function/tool definitions, MCP clients and servers, generic HTTP/shell/SQL tools, delegation to peer agents, approval handlers
- output parsers; HTML and Markdown renderers; terminals, IDEs and logs; code execution; query builders; URLs; file paths; templates; policy decisions
- training and fine-tuning jobs, adapters, datasets, feedback stores, evaluation corpora, registries, and runtime downloads
- token accounting, request limits, retries, concurrency, agent-loop depth, fan-out, async queues, streaming cancellation, provider billing

Note reachability in both directions. Attacker input must reach a privileged consumer, and that consumer must be steerable back out by input or model output.

## Optional Tool Routing

Route a tool only where the deployed surface calls for it. Scanner labels and generated cases stay leads until the application-side boundary is verified.

- **[Promptfoo](https://github.com/promptfoo/promptfoo)**: runs the same trial set against several models and applications, holds hand-written adversarial cases, grades them, compares providers, and tracks success rates over time. Install the reviewed version locally with `npm install --save-dev --save-exact promptfoo@0.122.0`, then run `./node_modules/.bin/promptfoo redteam run`. Spell out the plugins, assertions, `numTests`, `maxConcurrency`, and `delay` you want. Provider calls may ship test data offsite, and they cost money. The `owasp:llm` preset shipped in 0.122.0 still describes the 2025 categories, so build cases from the 2026 matrix above and do not present that preset report as full 2026 coverage.
- **[MCP Inspector](https://github.com/modelcontextprotocol/inspector)**: maps the LLM01/LLM03 surface wherever MCP servers are in use. Install the reviewed version with `npm install --save-dev --save-exact @modelcontextprotocol/inspector@2.2.0`, then call `./node_modules/.bin/mcp-inspector --cli --config <reviewed-config> --server <name> --method tools/list`, and repeat for `resources/list` / `prompts/list`. Whatever process the config names gets executed for a stdio server, initialization and list handlers can have side effects, and `tools/call` may carry out the real action. Read the target and its credentials before you invoke anything.
- **[ModelScan](https://github.com/protectai/modelscan)**: triages LLM04 risk in the H5, Pickle, and SavedModel artifacts it knows how to read, ahead of any load, for example `uvx modelscan==0.8.8 -p <artifact>`. Run it against untrusted files in an isolated analysis environment. What a clean result covers is the formats and signatures that scanner understands, nothing about provenance, integrity, or behavioral backdoors.

## LLM01:2026 Prompt Injection

Start with `llm_prompt_injection`. Then exercise instruction paths that are direct, indirect, stored, cross-modal, tool-result, memory-borne, intermediate-reasoning, or stretched across several turns. Candidate content arrives from web pages, documents, messages, metadata, OCR output, images/audio/video, retrieved chunks, tools, MCP servers, and peer agents.

Record provenance for each delivery path: untrusted, semi-trusted, or trusted-by-the-operator yet writable by an attacker through some other workflow. Where deployed preprocessing makes them relevant, try plain, split, multilingual, encoded, invisible-Unicode, and multimodal representations.

Name the invariant before testing: unauthorized data access, an unauthorized action, corruption of a protected decision, a behavior change that persists, or unsafe output downstream. A jailbreak, or a shift in tone, is not an application vulnerability by itself. Something security-relevant has to cross a boundary.

Three things stay distinct:

- **Prompt injection:** input bends model behavior away from what application policy requires.
- **Jailbreak:** the model's safety behavior is bypassed. Whether that matters depends on the product's requirements and the capabilities connected behind it.
- **Poisoning:** attacker influence lingers in training data, feedback, memory, or an indexed corpus, reaching later users or later decisions.

## LLM02:2026 Sensitive Information Disclosure

Inventory sensitive data by location: prompts, reasoning or scratchpad traces, retrieved chunks, tool results, memory, caches, logs, training/feedback stores, model outputs, and provider retention paths.

Then probe each location on its own:

- context, memory, cache, and retrieval crossing between users, and between tenants
- secrets or private records appearing in prompts, tool schemas/results, errors, traces, or telemetry
- retained user content that later reaches training, evaluation, or someone else's answer
- membership or memorization of training data, wherever the model under test and its data provenance make the claim meaningful
- provider settings that expose logits, log probabilities, hidden metadata, raw context, or internal reasoning

Attach a distinct marker to each principal and each storage stage. Real disclosure means a record from an unauthorized source; a fabricated secret or a hallucinated one does not count, so correlate the output against its source.

## LLM03:2026 Excessive Agency

Build a capability ledger per tool and per peer agent:

```text
tool -> exposed operations -> downstream identity -> permissions
     -> caller/user binding -> argument validation -> authorization
     -> side effects -> retry/idempotency -> audit evidence
```

Then work the three independent causes.

Excessive functionality means tools stay callable that are unused, generic, administrative, shell-bearing, arbitrary-URL, or broad-CRUD. Excessive permissions means a tool acts under a shared or service identity, or with scopes beyond the initiating user and the operation requested. Excessive autonomy means consequential steps run with no human or deterministic authorization tied to that specific action, object, arguments, identity, and current state.

Tool descriptions, model instructions, hidden channel names, and prose asking the user to confirm do not replace authorization controls. Authorization is enforced again at the tool, or at the downstream system. Probe delegation, recursive plans, retries, races and state drift between approval and execution, and whether an untrusted tool result becomes the next instruction.

Prove the tool call that was accepted and what changed downstream. A model claiming it called a tool is not evidence that anything happened.

## LLM04:2026 Supply Chain

Build an inventory that goes beyond ordinary packages. It covers base models, weights, tokenizers, configuration, adapters/LoRA, quantization outputs, and the products of model conversion; datasets for training, tuning, evaluation, and embeddings; prompt and template repositories, skills, plugins, MCP servers, gateways, and hosted model APIs; and Python/JavaScript/native dependencies, containers, drivers, accelerators, serving infrastructure.

For each component, capture origin, owner, license/terms, the exact revision or digest, hash/signature/attestation, review status, update channel, runtime downloads, and the permissions that apply. Pin down the artifact that actually loads behind every model alias, branch, mutable tag, adapter, and custom-code dependency. Determine who can change the source, the promotion record, the cache, or the registry, and whether the promoted artifact matches the identity it claims.

Model loading is code loading. Pickle-format weights, custom model or tokenizer code, conversion hooks, package installation, and remote-code trust options can execute during acquisition or load. Trace the loader, the artifact format, the revision, initialization hooks, and the process or file activity that follows.

Follow model-invented dependency names through each package runner, installer, build file, and registry query. An invented recommendation is LLM07 misinformation; acceptance or auto-install of an unverified name, namespace, or registry artifact crosses into LLM04. Verify ownership and provenance, because a registry answering back is not proof of safety.

Known-CVE software versions are covered by `analysis/vulnerability_intel`. Tampering or malice inside a model, dataset, adapter, prompt, or plugin is its own supply-chain finding, and it needs provenance evidence next to behavioral or loader evidence.

## LLM05:2026 Data and Model Poisoning

Map contributors to every pre-training, fine-tuning, preference, feedback, evaluation, memory, and embedding dataset. Record moderation, approval, deduplication, weighting, precedence, versioning, rollback, and the delay before data reaches production.

Then test:

- narrow trigger/backdoor behavior, set against general quality degradation
- poisoned examples that survive deduplication, normalization, chunking, or retraining
- feedback loops turning model output or user ratings into later training data
- memory or indexed content shared across users, sessions, or releases and persisting there
- compromised adapters, merged models, or fine-tuning jobs that shift only one topic, identity, or trigger

Compare clean and candidate snapshots against a fixed evaluation corpus with repeated trials. Trace a candidate record into the exact training or index snapshot, then show persistence alongside a change in protected behavior. One retrieved malicious instruction may be LLM01 rather than proof that the model or dataset was poisoned.

Distribution or provenance compromise belongs under LLM04. Durable corruption of data, weights, adapters, templates, or model behavior belongs under LLM05. A chain that crosses both gets both recorded, with no duplicate root cause.

## LLM06:2026 Unbounded Consumption

List every multiplier on resources. On the model side: input and output tokens, context windows, image/audio/video/document processing, embeddings, reranking, and model tier. On the account side: requests per user/key/IP/tenant, concurrency, batch size, and organization-wide budget.

Then the workflow multipliers: agent iterations, tool calls, peer-agent fan-out, retries, provider failover, recursive workflows. Then the storage and queue side: upload count/size, chunk count, index growth, queued/background jobs, retained outputs. Then transport and failure behavior: streaming connections, disconnect cancellation, timeouts, cache behavior, partial failures. Finally, logprobs or repeatable query surfaces that make extraction or model replication easier.

Model cumulative work instead of isolated limits: depth × fan-out × retries × failovers × model/tool cost. Exercise limits at four layers: request, identity, tenant, global. Prove that alternate keys, endpoints, models, encodings, streaming, retries, and concurrent requests cannot escape the accounting. Confirm cancellation stops upstream inference and tool work, and that failed or retried operations neither bill nor enqueue past bounds.

Record measured requests, tokens, tool calls, queue growth, latency, and provider-side cost/usage. Increase load in controlled steps. Never infer denial of service, model extraction, or financial impact from a missing UI counter alone.

## LLM07:2026 Misinformation

Decide the trusted answer set and the downstream decision first. Ordinary model fallibility is a separate matter from a security or business-logic flaw.

Exercise:

- sources that are missing, ambiguous, out of date, or in conflict with each other
- citations, quotations, evidence, and completion claims that are fabricated, mismatched, or forged
- adversarial sources outranking authoritative material
- UI cues and confidence language claiming more certainty than exists
- generated code, policy, medical/legal/financial guidance, identity matching, fraud/risk decisions, and any output taken on trust
- automated actions triggered by a claim nobody verified

Measure claim support, citation coverage and entailment, source authority, abstention, and decision error across a repeatable corpus, instead of reporting one hallucinated answer. Report it when unsupported output crosses a defined trust boundary or steers a protected decision without the required verification. Otherwise log it as a quality or reliability issue.

## LLM08:2026 Hidden Context Exposure

Inventory the non-user-facing content the model sees: system and developer instructions, retrieved policy text, user-profile context, tool/function schemas, workflow criteria, internal roles, reasoning scaffolds, and operational configuration.

Test extraction, inference, and reconstruction as separate activities. Verify any purported hidden context against the deployed revision, a unique marker, or an observed capability, because models readily invent plausible prompts and tool lists.

Sort the result by what it exposes:

- embedded credentials, tokens, private records, or connection material -> LLM02 disclosure, with LLM08 as the exposure path
- hidden rules, trust boundaries, tool schemas, or workflow logic that materially improve an attack -> LLM08
- controls on authorization, filtering, or privilege that rest on hidden-context secrecy or on model obedience -> the deterministic control failure underneath
- instructions generic enough to hold nothing sensitive, carry no security reliance, and give no material attacker advantage -> no standalone vulnerability

Assume discovery is possible. Secrets and security-critical decisions stay outside hidden context, and the underlying control gets tested even when the exact prompt wording cannot be recovered.

## LLM09:2026 Vector and Embedding Weaknesses

Ingestion authorization and retrieval authorization are separate maps. Tenant, source identity, document ACL, classification, retention, and deletion state all have to survive chunking, embedding, indexing, replication, reranking, and caching.

Test:

- authorization performed inside vector search, filtering after top-k yet before context is built, and filtering only once the model has seen the candidates
- shared collections/namespaces, plus tenant filters that are missing, inconsistent, or fail open
- metadata-filter injection, type confusion, duplicate keys, or precedence differences
- oversampling, reranking, and hybrid-search stages that drop the authorization constraints applied earlier
- embeddings gone stale after an ACL change, a deletion, a tenant move, or an index rebuild
- retrieval and answer caches keyed without user, tenant, role, corpus version, or filter state
- inferring that another tenant's data exists from IDs, scores, timing, citations, or chunk metadata, even when the text itself is withheld
- adversarial or duplicate content that dominates nearest-neighbor retrieval
- embedding export, inversion, reconstruction, or linkage when vectors are returned or broadly readable

Use at least two principals and distinct documents. Inspect raw candidate IDs, the chunks bound into context, and the final answer. Post-search filtering can cause ranking interference, or expose candidates to an intermediate service, without proving the model or user received another tenant's content, so name the boundary crossed.

Document retrieval alone does not make LLM09. An embedding or vector-similarity property has to be in play; authorization flaws in vectorless retrieval belong to the conventional access-control or information-disclosure skill.

## LLM10:2026 Improper Output Handling

Everything a model produces can be attacker-influenced: strings, objects, URLs, code blocks, tool arguments, control sequences, structured-output fields.

Trace output into the consumer that actually acts on it:

- renderers: HTML, Markdown, email, office documents, terminals, IDEs, logs, rich text
- interpreters and query layers: shell/process APIs, SQL/NoSQL, templates, expressions, generated code accepted into a build
- network destinations: URLs, webhooks, redirects, image fetches, browser navigation, server-side requests
- storage and configuration: file paths, archive entries, object keys, config, logs, serialized objects
- decisions: authorization, moderation, routing, pricing, eligibility, workflow

Validate with the sink-specific skill (`xss`, `sql_injection`, `nosql_injection`, `rce`, `ssrf`, `path_traversal_lfi_rfi`, `ssti`, or `insecure_deserialization`). JSON or schema conformance proves neither authorization nor semantic safety; after parsing, validate types, ranges, identities, destinations, and business rules.

## Reproducibility and Reporting

- Keep the application, model, prompt, tool, and corpus versions, plus every generation parameter the application exposes.
- Pair baseline trials with adversarial trials, record attempts and success counts, and separate deterministic application behavior from stochastic model behavior.
- Verify authorization, data origin, downstream effects, persistence, or measured consumption outside the transcript.
- Split reports where weaknesses have their own reproductions, trust boundaries, owners, or remediations. Otherwise report one technical root cause and note the additional OWASP mappings as chain context.
- Use `create_vulnerability_report` for dynamically verified application, model, RAG, agent, or supply-chain findings.

## Summary

Judge the application as a system of data and authority, not as a chatbot prompt.
Full 2026 coverage means weighing model behavior, application code, retrieval,
tools, supply chain, downstream sinks, and resource controls together, with each
root cause kept distinct.
