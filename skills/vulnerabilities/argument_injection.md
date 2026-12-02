---
name: argument-injection
description: Test shell-free command argument injection across argv builders and CLI parsers — option smuggling, response/config-file parsing, argument-boundary reparsing, and Windows Unicode-to-ANSI Best-Fit transformations
---

# Command Argument Injection

Reach for this page when attacker-influenced data ends up as an argument to a
trusted command-line program and no shell appears anywhere in the chain. The
question is narrow: can that value change the program's **option set, positional
operands, configuration, subcommand, or whatever parser sits downstream of it**?

Two sibling skills cover the neighbouring cases. Load `rce` when a shell is what
parses the command string. Load `semantic_confusion` when validation inspects one
representation while the CLI, filesystem, or configuration consumer acts on
another.

## Map Every Parser Boundary

Draw the transformation chain before you touch the target:

```text
request value
  -> application validation
  -> argv builder or command-line string serializer
  -> OS/process creation API
  -> runtime argv construction
  -> target option parser
  -> response/config/auth file parser, URL parser, or subcommand
```

Process creation APIs behave differently from one another:

- POSIX `execve(path, argv, envp)` and list-form subprocess APIs keep array-element boundaries intact. A space inside one element does not produce a second argument.
- Shell and string forms insert a tokenization step before the program ever sees `argv`.
- On Windows, an argument array is usually serialized into one command-line string and the child runtime parses it back. Quoting conventions differ between CRTs and between applications.
- Some programs reparse an argument on purpose: as a response file, configuration file, URL, expression, template, or nested command language.

Write down the exact API, platform, runtime, target binary and version, option
parser, and the `argv` the child actually observed.

## Injection Through Options and Subcommands

A value sitting where the developer expected an operand becomes an option the
moment it opens with an option prefix:

```text
intended: ["tool", USER_VALUE]
supplied: USER_VALUE = "--output=/controlled/path"
actual:   tool parses an output option instead of an operand
```

One memorized payload gets you nowhere, so enumerate option classes:

- file and directory options: output, upload, extraction, logs, cache, plugin, template, configuration
- transport options: URL schemes, proxies, certificates, credential and authentication files
- indirection options: hooks, helpers, filters, interpreters, external programs, dynamic libraries
- environment options: config overrides, environment definitions, working directories, search paths
- subcommands that expose administrative, import/export, restore, diagnostic, or execution functionality

Next, check whether the target honours `--` as an end-of-options marker, then check
whether the application actually positions it ahead of the untrusted operand. Never
assume every CLI respects `--`, or that the marker still holds once a subcommand
hands control to a second parser.

## Breaking Out of the Argument Boundary

This case requires a component that reparses or rebuilds arguments. Candidates:

- construction of a shell command or command string
- parent and child runtimes disagreeing on quoting or escaping under Windows
- custom launchers that treat newline, NUL, delimiter, or quoting characters specially
- wrappers that join an array and later split it apart again
- CGI or interpreter mappings that translate request data into command-line flags

Three outcomes are possible, and which one you landed in decides the report:

```text
["tool", "user --flag"]       # one argv element; no split by execve
["tool", "user", "--flag"]  # extra argv element reached the target
["tool", "@args.txt"]        # one element, then reparsed by the target
```

Logs are where people fool themselves. They routinely render arrays as strings, so
a split appears real when nothing was ever split. Take the child's actual arguments
from source instrumentation, a wrapper process, a debugger, an audit trace,
`/proc/<pid>/cmdline`, or the platform equivalent.

## Files: Response, Config, Authentication

Option parsing is frequently not the final parse. Plenty of trusted programs consume
a second language immediately afterwards:

- `@response-file` syntax, as used by compilers, linkers, JVM tooling, and custom launchers
- `--config` and `-K` targets, credential/auth files, includes, rc/profile locations
- key/value files, newline-delimited, built out of attacker-controlled fields
- file bodies where a control character conjures a fresh directive, identity, host, or option

Track influence over the **file path** and influence over the **file content** as
two separate primitives. Correct shell quoting buys nothing once a different grammar
tokenizes that file. Note duplicate-key behaviour, newline handling, comments,
escaping, include directives, and whether the first or the last value wins.

## Windows Best-Fit Unicode-to-ANSI Conversion

Narrow-character APIs and CRT startup paths on Windows may translate Unicode
command-line, environment, or filesystem data into an ANSI code page. Best-Fit
mapping can then introduce ASCII characters after validation has already finished.

The boundaries that matter here:

- the `GetCommandLineA` path, or a narrow `main(int, char **)` startup
- `GetEnvironmentVariableA`, `GetCurrentDirectoryA`, and the narrow filesystem API set
- framework or native-extension transitions from UTF-16 strings into an ANSI code page

The documented Windows command-line parser is `CommandLineToArgvW`; no documented
`CommandLineToArgvA` exists. Establish which CRT or application-specific parser
builds the narrow `argv`.

Treat any mapping as a code-page-specific hypothesis, never a universal payload.
Candidate transformations include soft hyphen to `-`, fullwidth/compatibility slash
characters to `/` or `\`, and compatibility quotes or letters collapsing to ASCII.
Capture four things:

- the submitted Unicode code points and their encoded bytes
- the active system/process code page
- the wide string before conversion
- the narrow bytes plus the final `argv` or filesystem path after conversion

Switching to wide-character APIs removes this particular conversion boundary. It
does not fix ordinary option injection.

## Reconnaissance

Source first. Find every process creation site and follow the data forward into the
consumer:

```text
exec*  posix_spawn  subprocess  ProcessBuilder  Runtime.exec
CreateProcess  ShellExecute  child_process  os/exec  Command
```

Then answer six questions for every attacker-controlled argument. Does it arrive as
its own argv element, or as part of a command string? Can it open with the target's
option prefix? Is an end-of-options marker supported, and is it positioned
correctly? Does a wrapper, CRT, shell, or the target itself reparse it? Can it
select a response/config/auth file, or inject directives into one? And which target
option or subcommand converts that control into read, write, request, identity, or
execution capability?

Black-box work runs the same questions from the outside. Put an ordinary operand
next to option-prefixed, delimiter-bearing, control-character, and
platform-specific Unicode variants, and only test options that genuinely exist in
the deployed binary/version.

## Validation

Show the final `argv`, or the input the secondary parser received. The application's
log line is not evidence.

Pair each candidate with a control run where the same bytes stay a literal operand,
and name the exact option, directive, subcommand, path, or handler that got
selected. Reproduce it on the deployed binary, runtime, code page, and config.

Label the primitive precisely. Option control, additional-argument control,
arbitrary directive control, and command execution are four different findings.

## Non-Findings

A value that stays one argv element and is only ever read as a positional operand is
not injection. Neither is `--` support placed before the value with no subparser
bypassing it, or a strict allowlist that blocks option prefixes with every later
transformation preserving that decision.

A delimiter that shows up only in logging or display formatting proves nothing. The
same goes for a response/config path you control whose contents or directives you
do not, and for a Unicode character accepted without any narrow/Best-Fit conversion
taking place.

One more: an injected option that exists on a different release or platform is not
on the deployed target.

## Takeaway

Argument injection means controlling a trusted program through its argv, or through
a parser that argv reaches. Keep the stages distinct in your model: list-form
execution, command-string tokenization, Windows runtime conversion, option parsing,
and response/config-file parsing each have their own exploit conditions.
