---
name: hypothesis
description: Local property-based differential testing with Hypothesis against parsers, canonicalizers, serializers, validators, routers, and other pure functions, built around stated invariants, shrinking, replayable results, and capped resource use
---

# Property-Based Testing With Hypothesis

[Hypothesis](https://hypothesis.readthedocs.io/) earns its place when a security property can be written against local code, and the suspected failure lives in combinations of encoding, normalization, structure, or parser recovery. Two situations pay off most: holding one implementation against another, and showing that validation and consumption extract the same meaning from one input.

Unrestricted generators have no business near a live service. Point Hypothesis at pure local adapters instead: no network, no subprocess, no filesystem, no persistent state. That constraint is also where the tool gives the most.

## Installation

An isolated virtual environment, with a version someone has reviewed pinned inside it:

```bash
python -m pip install 'hypothesis==<reviewed-version>'
```

Upstream repository: [Hypothesis](https://github.com/HypothesisWorks/hypothesis)

## Begin With the Invariant

State the relationship before choosing a single strategy. Common shapes:

```text
allowlist(raw) implies sink(canonicalize(raw)) remains inside the allowed origin/path
validator(raw) accepts implies consumer(raw) assigns the same media type/structure
parse_A(raw) and parse_B(raw) agree on message boundaries and authoritative fields
serialize(parse(raw)) cannot introduce a delimiter, wildcard, traversal, or new field
```

A test whose only claim is "does not crash" may still find robustness bugs. It proves no security differential, which is the point of being here.

## Smallest Differential Harness

```python
from hypothesis import given, settings, strategies as st


def outcome(parser, raw):
    try:
        return ("accept", parser(raw))
    except ExpectedParseError as exc:
        return ("reject", type(exc).__name__)


@settings(max_examples=250, deadline=500)
@given(st.text(max_size=128))
def test_security_boundary(raw: str) -> None:
    checked = outcome(security_parser, raw)
    consumed = outcome(sink_parser, raw)
    assert equivalent_security_meaning(checked, consumed)
```

- Bounds everywhere: string, list, and binary sizes, recursion, example count, and the deadline each get an explicit value.
- Build structured inputs from tokens that carry meaning. Undirected noise wastes examples.
- Give each outcome its own slot (accept, reject, error), so an ordinary parse rejection never reads as a property-test failure.
- Encode the real grammar with `st.one_of`, `st.sampled_from`, `st.lists`, `st.binary`, `st.text`, and composite strategies.
- Seed known delimiters and past regressions explicitly via `@example`.
- Leave the shrinker room to work. The smallest counterexample usually explains a parser disagreement better than any write-up.

## Axes Worth Generating

- percent encoding, its doubled form, broken escapes, and separators mixed inside one value
- case folding, IDNA labels, the normalization forms, lone surrogates, replacement characters
- `..`-style dot segments, back slashes where forward ones belong, absolute versus relative forms, collisions between sibling prefixes
- repeated fields, empty ones, first-versus-last wins, comma-joined values, case variants of a field name
- length claims that disagree with the byte count, truncation, padding, terminator handling
- nesting depth, key ordering, unknown keys, and whatever the parser does to recover from errors
- round trips through serialize then deserialize, plus behavior that shifts between versions

Take only the axes a target's transformation graph actually supports. Cartesian payload spraying buries causality.

## Replay and Determinism

- The counterexample the shrinker returns becomes a plain regression test.
- Record the code revision, dependency lock, locale, platform, and the version of every parser and library in play.
- Where replay across runs matters, park Hypothesis's example database in an artifact directory scoped to the task.
- Critical cases in CI rest on stored explicit regressions; randomized discovery plays a supporting role there.
- Name the nondeterminism before suppressing a health check. Shared caches, global state, environment, and timing all produce flaky false differentials.

## Containment and Resource Limits

- Wrap target functions so a test cannot reach the network or spawn commands.
- Parsers that need files get temporary directories and corpora with no secrets in them.
- A native parser belongs in a disposable container or process: no network, hard ceilings on CPU, memory, file size, and process count.
- Switching deadlines off everywhere to hide a hang is not acceptable. Isolate the deliberately slow example and bound that one.
- Crashes, timeouts, and runaway allocation are robustness results. Security-boundary impact or exploitability needs a separate proof.
- Production captures (credentials, customer content, live requests) never feed a generator until sanitized.

## Deliverable Checklist

1. the invariant, written down, plus the security boundary it protects
2. which adapters stood in, and which component and version pair were held up against each other
3. which strategies ran, and the resource limits that were actually bounded
4. the minimized counterexample alongside both readings of it
5. an explicit regression test that stays stable
6. the route by which a mismatch reaches code holding higher privilege
7. the outcome on the fixed version, or under the corrected invariant
