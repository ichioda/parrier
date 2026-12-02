---
name: python
description: Run Python through exec_command inside the SDK sandbox. Import the image-baked caido_api module whenever a Python script needs Caido proxy automation.
---

# Python Inside the Sandbox

`exec_command` is the only door to Python here; there is no dedicated executor.

Put reusable logic in a `.py` file and invoke it as `python3 <name>.py`. Quick throwaway transformations are fine through `python3 -c` or a short here-document.

Watch the `shell` parameter. It swaps POSIX shells (`bash`/`zsh`/`sh`) and nothing more; it does not pick an interpreter. The interpreter belongs inside `cmd`: `cmd="python3 -c '...'"`, never `shell=python3, cmd="..."`. The `shell=<interpreter>` shortcut fails in quiet ways. `python3` works only with `login=False` (the SDK appends `-l`/`-i`), while the other interpreters (`node`, `ruby`, `perl`) expect `-e` rather than `-c` and still fail with `login=False`.

## Driving the Proxy From Python

The sandbox image already has `caido_api` installed. Import it explicitly whenever Python needs Caido traffic or replay access:

```python
from caido_api import (
    list_requests,
    list_sitemap,
    repeat_request,
    scope_rules,
    view_request,
    view_sitemap_entry,
)
```

Helpers are all async, so call them from an async function or inside `asyncio.run(...)`:

```python
import asyncio

from caido_api import list_requests, view_request


async def main():
    posts = await list_requests(
        httpql_filter='req.method.eq:"POST" AND req.path.cont:"/api/"',
        first=50,
    )
    candidates = []
    for edge in posts.edges:
        request_id = edge.node.request.id
        body = await view_request(request_id, part="request")
        raw = body.request.raw.decode("utf-8", errors="replace")
        if "id=" in raw or "user=" in raw:
            candidates.append(request_id)

    print(f"{len(candidates)} candidates")
    print(candidates[:10])


asyncio.run(main())
```

What each helper does:

- `list_requests(httpql_filter=, first=50, after=, sort_by=, sort_order=, scope_id=)` returns a cursor-paginated Caido SDK `Connection`.
- `view_request(request_id, part="request")` returns one Caido SDK request object with raw request/response bytes attached.
- `repeat_request(request_id, modifications={...})` replays a captured request once you have changed `url`, `params`, `headers`, `body`, or `cookies`.
- `list_sitemap(scope_id=, parent_id=, depth="DIRECT", page=1)` walks Caido's request-tree view of the surface found so far. Leave `parent_id` off for root domains; pass an entry id with `depth="DIRECT"` or `"ALL"` to drill down.
- `view_sitemap_entry(entry_id)` returns one entry alongside its 30 most recent related requests.
- `scope_rules(action, allowlist=, denylist=, scope_id=, scope_name=)` maintains Caido scopes.

Arbitrary one-off requests (a fresh endpoint, an external API) go through `exec_command` with `curl` / `httpx` / `requests`. The sandbox `HTTP_PROXY` env pushes all of that through Caido automatically, so `list_requests` sees it and `repeat_request` can replay-and-modify any of it.

## Working Loop

Iterative exploit development wants the code in a file:

```text
1. Write or adjust a script unique to this task (e.g. `poc_<task-id>.py`, so it
   cannot overwrite a project file or another agent's script) using `apply_patch`.
2. Execute it through `exec_command`: `python3 poc_<task-id>.py`.
3. Keep editing and re-running until the proof-of-concept holds up.
```

## Adding Packages

Python lives in `/app/.venv`, and that virtualenv is already active (`python3` / `pip` resolve to it). Six libraries are **pre-installed**, so import them immediately without an install step: `requests`, `httpx`, `beautifulsoup4` (`bs4`), `lxml`, `pyjwt` (`jwt`), `cryptography`.

A one-off dependency for an exploit script comes from `uv` (baked into the image, markedly faster than pip):

```bash
uv pip install --python /app/.venv/bin/python <package>
```

Plain `pip install <package>` also works, since the venv is the active one. Install before the import, so scripts never die on `ModuleNotFoundError`.
