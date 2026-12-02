---
name: electron-desktop-apps
description: Assess Electron desktop apps along the renderer, preload, IPC, main-process, navigation, custom-protocol, storage, permission, and update trust boundaries; covers packaged apps, ASAR review, web-to-native capability analysis, and Electron-specific exploit chains
---

# Electron Applications

Use this skill when an Electron application is the target. Every webview desktop
framework raises the same broad question about web-to-native trust, but each
ships a different bridge, sandbox, updater, and process API. Map NW.js, CEF,
Tauri, or Wails on their own terms rather than importing what you learned from
Electron.

Companions: `browser_security` for browser state and navigation, `xss` for
renderer injection, `argument_injection` for native subprocess launches, and
`insecure_deserialization` or `rce` for a main-process sink.

## Mapping Architecture and Authority

Name the security principals first, then everything that crosses between them:

```text
origin + document + frame
  -> renderer JavaScript
  -> preload isolated world
  -> contextBridge API
  -> IPC channel
  -> sender/argument/identity checks
  -> main process or utility process
  -> filesystem, process, credential, media, network, update, or OS action
```

Write down the following:

- versions for the application, Electron, Chromium, and Node
- how the app is packaged: `app.asar`, unpacked resources, the entry point, fuses
- every child window, `BrowserWindow`, `WebContentsView`, `<webview>`, and session/partition
- the `webPreferences` in force: `preload`, `nodeIntegration`, `contextIsolation`, `sandbox`, `webSecurity`, `allowRunningInsecureContent`, experimental features, subframe/worker integration
- each export a preload publishes, and everyone who consumes `ipcMain.handle`/`ipcMain.on`
- which origins, documents, and frames can reach each of those exports
- deep links, custom protocols, navigation helpers, downloads, permissions, storage, and the update channels

A setting or a channel name is never evidence of authority by itself. Trace one
request from renderer input to the main-process effect, and note each
authorization decision along the way.

## Reconnaissance of Package and Source

Either extract the bundle with a reviewed, version-pinned ASAR implementation, or
read a tree that is already unpacked under `resources/app`. Locate the preload
paths, `package.json#main`, build metadata, native modules, the Electron version,
and the update configuration.

Grep for:

```text
BrowserWindow  WebContentsView  webviewTag  webPreferences
preload  contextBridge.exposeInMainWorld  ipcRenderer
ipcMain.handle  ipcMain.on  webContents.ipc
will-navigate  will-frame-navigate  will-redirect
setWindowOpenHandler  loadURL  loadFile  openExternal
setPermissionRequestHandler  registerSchemesAsPrivileged
setAsDefaultProtocolClient  open-url  second-instance
autoUpdater  electron-updater
```

Anything decompiled or bundled is a hypothesis until you confirm it. Source maps,
minification, generated IPC bindings, and runtime feature flags can all change
what the installed build actually executes.

## Analysing Preload and the Context Bridge

`nodeIntegration` being off does not make a preload safe: the script still holds
privileged Electron and Node access. Even under context isolation it can publish
selected functions and values into the page's main world.

Sort every export into a category:

- a narrow operation with a fixed channel and validated arguments
- a caller-chosen channel or event name
- `ipcRenderer`, Node/Electron modules, filesystem or process objects, or mutable privileged objects passed straight through
- event or callback registration that hands back the raw IPC event or privileged objects
- access to secrets, sessions, or storage
- an operation that only renderer JavaScript vouches for

A generic `send(channel, ...)` or `invoke(channel, ...)` bridge widens what a
renderer can reach, but the handler list registered in main is not an ACL. For
each handler, check:

- `event.senderFrame` URL/origin, and whether frame identity gets validated at all
- which `webContents`, window, session/partition, and application state the handler assumes
- user/tenant authorization, and where the request originated
- paths, URLs, command options, deserialization, and the expected argument schema
- what the returned value exposes, and which events a caller may subscribe to

That a handler exists says nothing about whether an untrusted frame can reach it
successfully.

## Boundaries of Navigation and Windows

`webPreferences` belongs to a `webContents`. Navigating a window does not quietly
reduce it to an ordinary browser tab, and a configured preload will run against
newly loaded documents, handing its bridge to content that was never supposed to
receive it.

Enumerate every route into navigation:

- a main-frame navigation started by the page or by the user (`will-navigate`)
- navigation inside a subframe (`will-frame-navigate`)
- server-side redirects (`will-redirect`)
- popups and new windows (`setWindowOpenHandler`)
- the app's own `loadURL`, `loadFile`, history, or routing-helper calls
- redirects arriving through a custom protocol, and external-link handlers

Programmatic navigation does not always pass `will-navigate`, so a registered
event does not mean enforcement is complete.

Parse the candidate URL with `URL` and compare explicit protocol, origin/host,
port, and path rules. A prefix comparison such as `startsWith("https://trusted.example")`
will not do. A single canonical policy has to cover initial loads, redirects,
frames, popups, programmatic loads, and URLs handed to the OS.

Before `shell.openExternal` runs, validate the scheme and the whole destination
the feature expects. Treat `file:`, custom schemes, handler-specific arguments,
credentials embedded in URLs, and ambiguous encodings as separate cases.

## Settings: Node, Isolation, Sandbox

- `nodeIntegration: true` on a renderer that can execute untrusted script hands over Node capability, and usually turns renderer injection into native code execution.
- `contextIsolation: false` weakens the boundary between the page and the preload world. On its own it is not proof of native code execution.
- `sandbox: false` drops Chromium process isolation. Identify which preload or renderer capabilities become reachable instead of reporting the flag.
- `webSecurity: false`, `allowRunningInsecureContent`, permissive experimental features, and unsafe `<webview>` preferences each move a different browser boundary, so each needs its own path to an exploit.
- With `nodeIntegrationInSubFrames` on, or preloads injected into frames, analyse sender and origin frame by frame.

Check what each Electron version defaults to. An omitted setting can behave
differently across major releases.

## Deep Links and Custom Protocols

URLs handed over by the OS, and second-instance command lines, are
attacker-controlled input. Model them that way:

```text
OS handler / browser / document
  -> custom scheme or argv
  -> URL/argument parsing
  -> application router
  -> renderer navigation or native operation
```

Probe the parser and the authority checks around host/path normalization,
duplicate parameters, encoding depth, file paths, option injection, and
cross-profile or cross-account routing. Establish which instance and which user
session receives the event.

For a custom application protocol, record whether the scheme registers as secure,
standard, CORS-enabled, stream-capable, or privileged, and what that does to
origin and storage behaviour.

## Secrets, Storage, and Permissions

Walk every session permission handler: media, notifications, geolocation,
clipboard, display capture, USB/HID/serial, filesystem access, external
protocols. Decisions must key off the requesting frame/origin, and must not be
inherited from a more trusted window.

List the secrets and capability-bearing state a renderer or preload can obtain:

- encryption keys, tokens, cookies, session identifiers, recovery material
- IndexedDB and local/session storage, cookies, cache, keychain wrappers, filesystem databases
- ports on localhost services, named pipes, Unix sockets, authentication material

Encrypting at rest achieves nothing when the renderer can read the key itself, or
ask a privileged bridge to decrypt on its behalf.

## Native Extensions and Updates

An update pipeline is a supply chain for executables. Trace it:

- where the feed URL comes from, and how the channel is selected
- TLS identity, redirect handling, proxy behaviour, metadata parsing
- signature and publisher verification on the artifact
- version/rollback policy, and what state a staged update sits in
- native modules, helper binaries, post-update hooks, installers

An attacker-controlled feed does not automatically yield native code execution
where independent artifact signatures are mandatory. Conversely, HTTPS does not
compensate for missing artifact authenticity or sloppy rollback behaviour.

## Proving the Path

- Pin the exact installed build, Electron version, preferences, preload, handler, and the origin of the document/frame under test.
- Show the complete path from attacker-controlled input or renderer state to the main-process operation.
- Record the outcome of sender and argument validation, not just that IPC transport succeeded.
- Retest after cross-origin navigation, a redirect, frame creation, window creation, or a session/profile change.
- Keep the rungs separate: renderer script execution, bridge access, accepted IPC, privileged data access, filesystem/process control, and native code execution last.

## Looks-Alike Non-Findings

- The preload or handler exists, but the document/frame under test cannot reach it.
- A registered channel rejects the sender, the identity, the state, or the arguments.
- `contextIsolation` or sandboxing is off while no privileged API is reachable.
- Navigation is blocked for user links but still possible from application code, or the reverse.
- A remote page reaches no preload export, no Node integration, no IPC route, and no privileged permission.
- A mutable update feed where every artifact and version transition authenticates independently.
- A secret-looking value that is synthetic test data, or authorizes nothing downstream.

## Bottom Line

Which document and frame can reach which native capability is the whole of
Electron security. Draw navigation, preload exports, IPC sender checks,
permissions, storage, protocols, and updates into one authority graph, then prove
the entire path to the privileged operation.
