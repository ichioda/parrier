#!/usr/bin/env python3
"""Parrier frida control driver.

Runs one bounded frida session against the USB device and prints a single JSON
object on stdout. The Go wrapper (frida.go) execs this script; nothing else
parses frida output.

  python driver.py --spawn PKG --script hook.js --timeout 8
  python driver.py --attach PKG|PID --script hook.js --timeout 8
  python driver.py --list-apps
  python driver.py --list-procs
  python driver.py --check-server
  python driver.py --version

Output shapes:
  {"ok": true, "messages": [...]}            spawn/attach
  {"ok": true, "items": [...], "count": N}   list modes
  {"ok": true, "version": "17.10.1"}         --version
  {"ok": true, "host": "...", "processes": N} --check-server
  {"ok": false, "error": "..."}              anything that failed

Frida 17 removed the global `Java`/`ObjC` from a raw session.create_script():
a script only sees them after `import Java from 'frida-java-bridge'` (or
`frida-objc-bridge`), and that import has to be resolved at compile time. So
every user script is run through frida.Compiler() with AGENT_DIR (package.json
+ node_modules holding the two bridges) as project_root, and the bundle it
returns is what reaches create_script.

// ponytail: one fixed message-collection window (sleep, then detach). Upgrade
to a done-sentinel when a hook has to span multiple tool calls.
"""

import argparse
import base64
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import time

# Bound what one tool call can hand back to the model. A crypto hook can fire
# thousands of times in an 8s window; the agent only needs a sample.
MAX_MESSAGES = 1000
MAX_DATA_BYTES = 8192

# Stable error_class token -> next-action hint. One source of truth; the Go
# side and the skill doc branch on the token, the model reads the hint. Keep in
# sync with the table in skills/technologies/android_dynamic_frida.md.
HINTS = {
    "device_unreachable": "run ensure_frida, then retry",
    "process_not_running": "target not running — use spawn=true, or frida_list_procs to confirm the pid",
    "attach_blocked_ptrace": "target IS running, but Frida attach was refused (likely self-ptrace / anti-debug holding TracerPid) — do NOT retry frida_attach; use frida_spawn_hook(package=..., modes=\"bypass\") instead",
    "package_not_found": "wrong package id — confirm with frida_list_apps",
    "compile_error": "JS failed to compile; check syntax and verify Frida 17 APIs with frida_api_doc",
    "class_not_loaded": "class not loaded yet — spawn=true for startup classes, or enumerate to get the real name",
    "missing_bridge_import": "add `import Java from 'frida-java-bridge';` at top level",
    "script_error": "script threw a runtime exception; inspect script_errors, check Frida 17 signatures with frida_api_doc, and fix the JS",
    "process_died": "process died in-window — pass modes='bypass' (or search bypass patterns with frida_search), then retry",
    "no_messages": "hook never fired — call the target method from the script (Java.choose a live instance, or Java.use(...).$new()) instead of driving the UI with adb taps; frida_search for a working hook pattern",
    "session_timeout": "app hung or blocked by anti-debug/ptrace — retry with spawn=true (auto-kills stale pid) or adb shell am force-stop",
}

PRELUDE_INSTALLED_PREFIXES = ("install.",)
PRELUDE_SKIPPED_PREFIXES = ("skip.", "miss.")
# A canned bypass/unpin hook firing ("bypass.File.exists" on every su probe) is
# evidence the prelude worked, not a hook result: it is counted per tag with
# its first payload kept, so a dozen root probes do not crowd out the custom
# script's own send() payloads.
PRELUDE_FIRED_PREFIXES = ("bypass.",)
CANNED_READY_HOOKS = ("unpin", "crypto", "storage", "biometric", "webview", "ipc")


def classify_prelude_payload(payload):
    """Classify a send() payload as a canned prelude setup message.

    Returns ("installed", tag), ("skipped", tag), ("fired", tag),
    ("candidates", "bypass") for the bypass prelude's detector list, or
    (None, None) for real hook messages. Canned modes also emit {"hook": "<mode>", "done": true} when
    they finish installing hooks; fold those as ("installed", "hook.<mode>")
    so they neither clutter messages[] nor mask no_messages.
    """
    if not isinstance(payload, dict):
        return None, None
    tag = payload.get("tag")
    if isinstance(tag, str):
        if tag.startswith(PRELUDE_INSTALLED_PREFIXES):
            return "installed", tag
        if tag.startswith(PRELUDE_SKIPPED_PREFIXES):
            return "skipped", tag
        if tag.startswith(PRELUDE_FIRED_PREFIXES):
            return "fired", tag
    hook = payload.get("hook")
    if hook == "bypass" and "detector_candidates" in payload:
        return "candidates", "bypass"
    if hook in CANNED_READY_HOOKS and payload.get("done") is True and len(payload) == 2:
        return "installed", "hook.%s" % hook
    return None, None


def is_done_sentinel(payload):
    """Return True if a send() payload asks the driver to end the window early.

    Supports send({__parrier_done: true}) and send({done: true, ...}) (including
    custom send({hook: "...", ..., done: true}) payloads) while ignoring canned
    mode setup markers like {hook: "unpin", done: true} and note({tag: ...}).
    """
    if not isinstance(payload, dict):
        return False
    if payload.get("__parrier_done") is True:
        return True
    if payload.get("done") is True:
        if "tag" in payload:
            return False
        if payload.get("hook") in CANNED_READY_HOOKS and len(payload) == 2:
            return False
        return True
    return False


def find_running_target(device, target):
    """Return the running PID for an attach target if Frida still lists it.

    Used to distinguish a dead process from one that is alive but refuses
    ptrace attach (self-ptrace child watchdog / TracerPid != 0).
    """
    text = str(target).strip()
    if not text:
        return 0
    want_pid = int(text) if text.isdigit() else 0
    try:
        for app in device.enumerate_applications():
            pid = int(getattr(app, "pid", 0) or 0)
            if pid <= 0:
                continue
            if (want_pid and pid == want_pid) or getattr(app, "identifier", "") == text:
                return pid
    except Exception:  # noqa: BLE001
        pass
    try:
        for proc in device.enumerate_processes():
            pid = int(getattr(proc, "pid", 0) or 0)
            if pid <= 0:
                continue
            if (want_pid and pid == want_pid) or getattr(proc, "name", "") == text:
                return pid
    except Exception:  # noqa: BLE001
        pass
    return 0


def resolve_attach_target(device, target):
    """Resolve an --attach target to a PID when possible.

    Numeric strings pass through as int(target). Non-numeric strings are first
    matched against running applications' package identifiers (app.identifier ==
    target and app.pid > 0), because multi-process Android apps can have a
    forked child process named after the package while the main UI process has
    the app's display name. Falls back to the raw process name if no running
    application matches.
    """
    if isinstance(target, int):
        return target
    text = str(target).strip()
    if text.isdigit():
        return int(text)
    try:
        for app in device.enumerate_applications():
            if getattr(app, "identifier", "") == text:
                pid = int(getattr(app, "pid", 0) or 0)
                if pid > 0:
                    return pid
    except Exception:  # noqa: BLE001
        pass
    return text


def classify_failure(error_text, exc_type=""):
    """Map a hard failure's text/exception type to a stable error_class token.

    Covers the failures that surface as an exception or a fail() string
    (device, attach target, spawn package, compile). Script-side errors and
    silent sessions are classified separately from collected messages.
    """
    low = (error_text or "").lower()
    if "not reachable through frida" in low or "no usb device reachable" in low:
        return "device_unreachable"
    if exc_type == "ProcessNotFoundError" or "unable to find process" in low or "process not found" in low:
        return "process_not_running"
    if (
        exc_type in ("TimedOutError", "ProcessNotRespondingError")
        or "unexpectedly timed out" in low
        or "timeout was reached" in low
    ):
        return "session_timeout"
    if "unable to find application" in low:
        return "package_not_found"
    if "compile failed:" in low:
        return "compile_error"
    return None


def classify_session(descriptions, detached_reason, send_count):
    """Classify an otherwise-complete session that produced nothing useful.

    descriptions: type==error message descriptions seen in the window.
    send_count: number of non-error (send) messages collected.
    Returns a token or None. Script errors win over silence.
    """
    for desc in descriptions:
        if "ClassNotFoundException" in desc:
            return "class_not_loaded"
        if "'Java' is not defined" in desc or ("ReferenceError" in desc and "Java" in desc):
            return "missing_bridge_import"
    if descriptions:
        return "script_error"
    if send_count == 0:
        if detached_reason == "process-terminated":
            return "process_died"
        return "no_messages"
    return None


# The two JS bridges a user script may import. They must be installed for the
# compiler to resolve the import.
AGENT_MANIFEST = {
    "name": "parrier-frida-agent",
    "private": True,
    "dependencies": {"frida-java-bridge": "*", "frida-objc-bridge": "*"},
}


def emit(obj):
    json.dump(obj, sys.stdout)
    sys.stdout.write("\n")
    sys.stdout.flush()


def fail(message, error_class=None, hint=None):
    obj = {"ok": False, "error": str(message)}
    if error_class:
        obj["error_class"] = error_class
        obj["hint"] = hint if hint is not None else HINTS.get(error_class, "")
    emit(obj)
    return 1


def agent_dir():
    """Directory holding package.json + node_modules for the JS bridges.

    Source checkouts keep it next to this file (internal/frida/agent). The Go
    wrapper embeds this driver into a temp dir, so fall back to a stable
    per-user cache dir seeded with the same manifest.
    """
    beside = os.path.join(os.path.dirname(os.path.abspath(__file__)), "agent")
    if os.path.isdir(beside):
        return beside
    # ponytail: temp-dir cache, one npm install per machine until temp is
    # cleaned. Point at a real state dir if install cost starts to matter.
    cache = os.path.join(tempfile.gettempdir(), "parrier-frida-agent")
    os.makedirs(cache, exist_ok=True)
    manifest = os.path.join(cache, "package.json")
    if not os.path.exists(manifest):
        with open(manifest, "w", encoding="utf-8") as handle:
            json.dump(AGENT_MANIFEST, handle)
    return cache


def ensure_agent(path):
    """npm install the bridges once. Returns an error string, or None."""
    if os.path.isdir(os.path.join(path, "node_modules", "frida-java-bridge")):
        return None
    # Container images ship the bridges prebuilt (read-only); copy them into the
    # writable cache once instead of needing npm and registry access at run time.
    seed = os.environ.get("PARRIER_FRIDA_AGENT_SEED", "")
    if seed and os.path.isdir(os.path.join(seed, "node_modules", "frida-java-bridge")):
        try:
            shutil.copytree(os.path.join(seed, "node_modules"),
                            os.path.join(path, "node_modules"), dirs_exist_ok=True)
            return None
        except OSError as exc:
            return "copy frida bridges from %s failed: %s" % (seed, exc)
    # shutil.which so the Windows npm.cmd shim resolves (CreateProcess ignores PATHEXT).
    npm = shutil.which("npm")
    if npm is None:
        return "node required for frida script compilation: npm not found on PATH"
    try:
        subprocess.run(
            [npm, "install", "--no-audit", "--no-fund"],
            cwd=path, check=True, capture_output=True, text=True,
        )
    except FileNotFoundError as exc:
        return "node required for frida script compilation: %s" % exc
    except subprocess.CalledProcessError as exc:
        detail = (exc.stderr or exc.stdout or "").strip() or str(exc)
        return "npm install failed in %s: %s" % (path, detail)
    return None


def compile_script(frida, script_path):
    """Compile one user script into a frida bundle. Returns (bundle, error)."""
    path = agent_dir()
    err = ensure_agent(path)
    if err:
        return None, err
    try:
        with open(script_path, "r", encoding="utf-8") as handle:
            body = handle.read()
    except OSError as exc:
        return None, "cannot read script %s: %s" % (script_path, exc)
    # The compiler only accepts an entrypoint inside project_root, so stage the
    # user script there and delete it again.
    entry = os.path.join(path, ".parrier-entry-%d-%d.js" % (os.getpid(), int(time.time() * 1000)))
    try:
        with open(entry, "w", encoding="utf-8") as handle:
            handle.write(body)
        return frida.Compiler().build(entry, project_root=path), None
    except Exception as exc:  # noqa: BLE001 - reported as structured JSON
        # ponytail: the compiler only says "compilation failed"; a missing Java
        # import is not a compile error (it throws at runtime), so no hint here.
        return None, "compile failed: %s" % exc
    finally:
        try:
            os.remove(entry)
        except OSError:
            pass


def main(argv):
    parser = argparse.ArgumentParser(
        description="Parrier frida driver: one bounded spawn/attach session, JSON out."
    )
    action = parser.add_mutually_exclusive_group(required=True)
    action.add_argument("--spawn", metavar="PKG", help="package to spawn and hook")
    action.add_argument("--attach", metavar="TARGET", help="running package id or numeric pid")
    action.add_argument("--list-apps", action="store_true", help="list installed applications")
    action.add_argument("--list-procs", action="store_true", help="list running processes")
    action.add_argument("--check-server", action="store_true", help="probe that frida-server answers")
    action.add_argument("--version", action="store_true", help="print the host frida module version")
    parser.add_argument("--script", metavar="FILE", help="JavaScript file to load")
    parser.add_argument("--timeout", type=float, default=8.0,
                        help="seconds to collect messages (default 8)")
    parser.add_argument("--connect-timeout", type=float, default=10.0,
                        help="seconds to wait for the USB device (default 10)")
    parser.add_argument("--device", metavar="SERIAL", default="", help="adb device serial (host:port) to target; empty uses the USB device")
    args = parser.parse_args(argv)

    try:
        import frida
    except Exception as exc:  # noqa: BLE001 - reported as structured JSON
        return fail("frida python module unavailable: %s (pip install frida)" % exc)

    if args.version:
        emit({"ok": True, "version": getattr(frida, "__version__", "unknown")})
        return 0

    try:
        if args.device:
            device = frida.get_device(args.device, timeout=max(0.5, args.connect_timeout))
        else:
            device = frida.get_usb_device(timeout=max(0.5, args.connect_timeout))
    except Exception as exc:  # noqa: BLE001
        if args.device:
            return fail("device %r not reachable through frida: %s" % (args.device, exc), "device_unreachable")
        return fail("no USB device reachable through frida: %s" % exc, "device_unreachable")

    if args.check_server:
        try:
            processes = device.enumerate_processes()
        except Exception as exc:  # noqa: BLE001
            return fail("frida-server is not answering: %s" % exc)
        emit({
            "ok": True,
            "host": getattr(frida, "__version__", "unknown"),
            "processes": len(processes),
        })
        return 0

    if args.list_apps:
        try:
            apps = device.enumerate_applications()
        except Exception as exc:  # noqa: BLE001
            return fail("enumerate_applications failed: %s" % exc)
        items = [{
            "identifier": getattr(app, "identifier", ""),
            "name": getattr(app, "name", ""),
            "pid": int(getattr(app, "pid", 0) or 0),
            "running": bool(getattr(app, "pid", 0)),
        } for app in apps]
        emit({"ok": True, "items": items, "count": len(items)})
        return 0

    if args.list_procs:
        try:
            procs = device.enumerate_processes()
        except Exception as exc:  # noqa: BLE001
            return fail("enumerate_processes failed: %s" % exc)
        items = [{"pid": int(p.pid), "name": p.name} for p in procs]
        emit({"ok": True, "items": items, "count": len(items)})
        return 0

    if not args.script:
        return fail("--script is required with --spawn/--attach")

    # Compile before spawning: a bad import must not leave a spawned process
    # suspended.
    bundle, err = compile_script(frida, args.script)
    if err:
        return fail(err, classify_failure(err))

    messages = []
    truncated = False
    error_descriptions = []   # type==error descriptions, for session classification
    prelude_installed = []
    prelude_skipped = []
    prelude_fired = {}  # tag -> {"count": n, "first": payload}
    detector_candidates = []
    # Mutated from the frida message thread; plain dict avoids nonlocal races.
    clock = {"origin": None, "first": None, "last": None}
    done = {"at": None}

    def on_message(message, data):
        nonlocal truncated
        now = time.monotonic()
        if isinstance(message, dict) and message.get("type") == "send":
            payload = message.get("payload")
            kind, tag = classify_prelude_payload(payload)
            if kind == "installed":
                prelude_installed.append(tag)
                return
            if kind == "skipped":
                prelude_skipped.append(tag)
                return
            if kind == "candidates":
                detector_candidates[:] = payload.get("detector_candidates") or []
                return
            if kind == "fired":
                entry = prelude_fired.setdefault(tag, {"count": 0, "first": payload})
                entry["count"] += 1
                return
            if is_done_sentinel(payload) and done["at"] is None:
                done["at"] = now + 0.15
        if clock["origin"] is not None:
            rel = max(0.0, now - clock["origin"])
            if clock["first"] is None:
                clock["first"] = rel
            clock["last"] = rel
        if isinstance(message, dict) and message.get("type") == "error":
            error_descriptions.append(str(message.get("description", "")))
        if len(messages) >= MAX_MESSAGES:
            truncated = True
            return
        entry = {"message": message}
        if data is not None:
            if len(data) <= MAX_DATA_BYTES:
                entry["data_base64"] = base64.b64encode(bytes(data)).decode("ascii")
            else:
                entry["data_base64"] = base64.b64encode(bytes(data[:MAX_DATA_BYTES])).decode("ascii")
                entry["data_truncated"] = True
        messages.append(entry)

    # Captured from the session's 'detached' callback (registered before load).
    detached = {"reason": None}

    def on_detached(reason, *_):
        detached["reason"] = reason

    session = None
    spawned_pid = None
    attached_pid = 0
    resumed = False
    teardown_hung = False
    collection_elapsed = None
    try:
        if args.spawn:
            # Clear any stale/traced/SIGSTOP instance of the package before
            # spawning, otherwise Frida hangs with TimedOutError or
            # ProcessNotRespondingError. Match both package identifier and its
            # display name so orphaned processes from multi-process apps are
            # cleaned up too.
            stale_pids = set()
            stale_names = {args.spawn}
            try:
                for app in device.enumerate_applications():
                    if app.identifier == args.spawn:
                        if getattr(app, "name", ""):
                            stale_names.add(app.name)
                        if app.pid > 0:
                            stale_pids.add(app.pid)
            except Exception:  # noqa: BLE001
                pass
            try:
                for proc in device.enumerate_processes():
                    if proc.name in stale_names and proc.pid > 0:
                        stale_pids.add(proc.pid)
            except Exception:  # noqa: BLE001
                pass
            for spid in stale_pids:
                try:
                    device.kill(spid)
                except Exception:  # noqa: BLE001
                    pass
            spawned_pid = device.spawn([args.spawn])
            session = device.attach(spawned_pid)
        else:
            resolved = resolve_attach_target(device, args.attach)
            session = device.attach(resolved)
            attached_pid = int(getattr(session, "pid", 0) or (resolved if isinstance(resolved, int) else 0))
        # Register detached BEFORE load so a process that dies during load is
        # still attributed ('process-terminated' vs a clean window end).
        session.on("detached", on_detached)
        script = session.create_script(bundle)
        script.on("message", on_message)
        window = max(0.0, min(args.timeout, 300.0))
        clock["origin"] = time.monotonic()
        script.load()
        if spawned_pid is not None:
            device.resume(spawned_pid)
            resumed = True
        # Poll instead of one sleep so a detached process or done sentinel ends
        # the window early.
        deadline = clock["origin"] + window
        while time.monotonic() < deadline:
            if detached["reason"] is not None:
                break
            if done["at"] is not None and time.monotonic() >= done["at"]:
                break
            time.sleep(0.05)
        collection_elapsed = time.monotonic() - clock["origin"]
    except Exception as exc:  # noqa: BLE001
        exc_type = type(exc).__name__
        text = "%s: %s" % (exc_type, exc)
        token = classify_failure(text, exc_type)
        hint = None
        if not args.spawn and token == "process_not_running":
            running_pid = find_running_target(device, args.attach)
            if running_pid > 0:
                token = "attach_blocked_ptrace"
                hint = (
                    "target pid=%d IS running, but Frida attach was refused "
                    "(anti-debug self-ptrace / TracerPid != 0) — do NOT retry "
                    "frida_attach; use frida_spawn_hook(package=..., modes=\"bypass\") instead"
                    % running_pid
                )
        return fail(text, token, hint)
    finally:
        def _teardown():
            if session is not None:
                try:
                    session.detach()
                except Exception:  # noqa: BLE001 - process may already be gone
                    pass
            if spawned_pid is not None and not resumed:
                try:
                    device.kill(spawned_pid)
                except Exception:  # noqa: BLE001
                    pass

        if session is not None or (spawned_pid is not None and not resumed):
            t = threading.Thread(target=_teardown, daemon=True)
            t.start()
            t.join(3.0)
            if t.is_alive():
                teardown_hung = True

    if collection_elapsed is not None:
        elapsed = collection_elapsed
    elif clock["origin"] is not None:
        elapsed = time.monotonic() - clock["origin"]
    else:
        elapsed = 0.0
    window = max(0.0, min(args.timeout, 300.0))
    error_count = len(error_descriptions)
    send_count = len(messages) - error_count
    result = {
        "ok": True,
        "messages": messages,
        "truncated": truncated,
        "message_count": len(messages),
        "error_count": error_count,
        "session": {
            "spawned": bool(args.spawn),
            "pid": int(spawned_pid or attached_pid or 0),
            "resumed": resumed,
            "detached_reason": detached["reason"],
        },
        "timing": {
            "window_s": round(window, 3),
            "elapsed_s": round(elapsed, 3),
            "first_msg_s": clock["first"],
            "last_msg_s": clock["last"],
            "ended_early": (detached["reason"] is not None or done["at"] is not None) and elapsed < window - 0.1,
        },
    }
    if prelude_installed or prelude_skipped or prelude_fired or detector_candidates:
        result["prelude"] = {
            "installed": prelude_installed,
            "skipped": prelude_skipped,
        }
        if prelude_fired:
            result["prelude"]["fired"] = prelude_fired
        if detector_candidates:
            result["prelude"]["detector_candidates"] = detector_candidates
    # Diagnose a complete-but-useless session so the model can branch without a
    # device round-trip. Messages stay intact; this only annotates.
    token = classify_session(error_descriptions, detached["reason"], send_count)
    if token:
        result["error_class"] = token
        result["hint"] = HINTS.get(token, "")
    emit(result)
    if teardown_hung:
        os._exit(0)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
