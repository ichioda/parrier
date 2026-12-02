---
name: prototype-pollution
description: Prototype pollution testing in browsers and on servers — object merge bugs in JavaScript, Node.js code-execution chains, and ways around key filters
triggers: "__proto__, constructor.prototype, prototype pollution"
---

# Prototype Pollution

Object shapes are inherited. Corrupt `Object.prototype`, `Array.prototype`, or
anything further up that chain and every instance downstream inherits the corruption:
the application reasons wrongly about its own objects, services fall over, and under
Node.js the pollution can be chained through gadgets already sitting in the dependency
tree into remote code execution. Test it anywhere attacker-supplied keys get folded
into objects without a whitelist of safe names.

## Where It Applies

**Runtimes and Languages**
- JavaScript and TypeScript, both in a browser and under Node.js
- Parsers that keep `__proto__`, `constructor`, or `prototype` as live object keys
- Server-side template engines plus the utilities that merge configuration blobs

**Ways Input Arrives**
- JSON payloads, query strings, multipart fields
- Nested objects written in bracket notation (`__proto__[key]=value`)
- WebSocket frames, GraphQL variable maps, imported files (JSON, YAML)

**Patterns That Bite**
- Recursive copy helpers: `lodash.merge`, `jQuery.extend`, hand-rolled `Object.assign` loops
- Query-string parsers such as `qs`, or `body-parser` when it builds nested objects
- Router state hydration, analytics SDK config merging

No single item on those lists is dangerous by itself. The danger is the combination: a
recursive merge that accepts arbitrary keys, whose result then flows into logic that
reads inherited properties.

## Core Flaws

### Browser-Context Pollution

Three ways a polluted key pays off. It can slip past an authorization check that reads
`user.isAdmin` off the prototype. It can reach DOM XSS when a polluted property is
handed to `innerHTML`, `document.write`, or a script loader. And when defaults come
from a shared prototype, it can steer cookies or sessions.

**Payload forms**
```json
{"__proto__": {"isAdmin": true}}
{"constructor": {"prototype": {"isAdmin": true}}}
{"__proto__.polluted": "yes"}
```

**Bracket notation (qs-style)**
```
?__proto__[isAdmin]=true
?constructor[prototype][isAdmin]=true
```

### Node.js Server-Side Pollution

**Sinks seen in the wild**
- `lodash.merge`, `lodash.defaultsDeep`, `deep-extend`, `merge-options`
- Express and query-string parsers that accept nested objects
- YAML `load()` rather than `safeLoad` fed a document carrying prototype keys
- `JSON.parse` output merged into a live object that lacks a null prototype

That last one deserves a second look. `JSON.parse` on its own is safe. The primitive
appears when the merge that follows lands the result on a normal object prototype.

**Chains that end in execution**
Point the polluted property at something `child_process`, a template engine, or a
`require` path reads at runtime:
```json
{"__proto__": {"shell": "/proc/self/exe", "argv0": "node", "NODE_OPTIONS": "--require /tmp/evil.js"}}
{"__proto__": {"outputFunctionName": "x;process.mainModule.require('child_process').execSync('id')//"}}
```

Which gadgets exist is decided by installed versions: fingerprint the framework and library versions first.

### Evading Key Filters

**Getting past sanitizers**
- Unicode normalization tricks: alternative `__proto__` spellings, fullwidth underscores
- Nested spelling: reach through `constructor.prototype` when `__proto__` is banned
- Array forms: `__proto__[0]`, `[].__proto__`
- Parsers that honour `$` or `.` prefixed keys (MongoDB operator overlap; the nosql_injection skill covers that class)

**Gaps left by freeze/seal**
Pollution can land before `Object.freeze` is applied to an instance, which leaves the
prototype writable. Any object built after the merge inherits whatever landed.

## Workflow

Start by finding the merges: extend, merge, defaults, and deep-copy calls that take an
attacker-controlled object.

Before anything else, drop a unique key on the prototype and watch what happens:
```json
{"__proto__": {"pollutionCanary": "yes"}}
```
A behaviour change, odd errors, or a later request that reads the shared state all
count as a hit.

Then vary the spelling (`__proto__`, `constructor.prototype`, nested brackets) and
walk the transports: the same endpoint through JSON body, query string, multipart, and
WebSocket.

Under Node.js, hunt gadget paths by mapping the polluted key onto sinks in the
dependency tree (ejs, pug, handlebars, child_process wrappers). In the browser, ask
whether the polluted property changes routing, an auth UI element, or a DOM sink.

## Proving It

Demonstrate the property sitting on `Object.prototype`, or whichever prototype is in
play, plus an unrelated object behaving differently because of it. Then name the
consequence (auth bypass, script execution, or a server-side command) with the
smallest proof that still works.

Persistence is the next requirement: across requests on a server, across the page
lifetime in a browser. Name the exact merge function and the input path that fed it,
parameter name and content type included.

Finally, confirm the fix removes the primitive: null-prototype objects,
`Object.create(null)`, or blocking `__proto__`/`constructor`/`prototype` keys.

## Not a Finding

When the parser strips `__proto__` before the merge, the marker never reaches the
prototype and there is nothing to report. The same holds for a framework that builds
every option object with `Object.create(null)`.

Reflection is not pollution: a key echoed back in JSON but never merged into an object
graph proves nothing. A hardened library with frozen prototypes shows no behavioural
change at all.

A WAF rejection is not a finding either, provided every alternative spelling gets
rejected just as consistently.

## Workarounds When a Filter Exists

- Swap `__proto__` for `constructor[prototype]` when only one spelling is filtered
- Reach through arrays: `__proto__[key]`, `[].__proto__.key`
- Move content types: JSON first, then `application/x-www-form-urlencoded`, then multipart
- Split the pollution across several parameters that get merged one after another
- Go second-order: store the payload now, let a background job or export pipeline run the merge later

## Consequences

On the client side expect account takeover paths through a polluted authorization
flag, DOM XSS, and session theft. Server side, a known Node.js gadget chain carries it
to remote code execution. Pollute a property that gets read nearly everywhere and you
have denial of service.

## Field Notes

1. Confirm the primitive with a unique canary (`pollutionCanary_<random>`) before reaching for an execution gadget
2. In source, grep for `merge`, `extend`, `defaultsDeep`, and `assign` where user input flows in
3. Cover config merges on the response/template side too, not only request parsing (second-order)
4. Node gadget chains are tied to specific versions, so read the installed version before claiming execution
5. If polluted keys reach a rendering config, the same finding may also be client-side template injection

## Utilities

Most of the work is payload shape (above) plus a little help. The sandbox carries `go`
and `nuclei`; `ppfuzz` builds to one static binary.

- **ppfuzz** (dwisiswant0): a fast Rust fuzzer for client-side pollution, shipped as a single binary; handy for spraying URL and parameter shapes at many endpoints: `ppfuzz -l urls.txt`
- **nuclei** (preinstalled): ships pollution templates for quick triage: `nuclei -u https://target -tags prototype-pollution`
- **BlackFan `client-side-prototype-pollution`**: not software so much as the reference catalogue of gadgets. It maps polluted keys onto concrete DOM-XSS sinks per library (jQuery, Popper, Wistia, and others). Use it to convert a bare pollution finding into demonstrated impact.

Server-side gadget hunting has no trustworthy one-click answer. Where you have source
access, enumerate `node_modules` and line polluted keys up with sinks (as described
above: `ejs`/`pug` `outputFunctionName`, `child_process` `shell`/`NODE_OPTIONS`).

## Closing

Any recursive merge that accepts arbitrary keys from a user deserves a prototype
pollution test. Block `__proto__`, `constructor`, and `prototype`, prefer
null-prototype objects, and prove the effect through behaviour rather than a
reflected key.
