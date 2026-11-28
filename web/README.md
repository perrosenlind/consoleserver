# csd web UI

The browser frontend of the console server. It is built with TypeScript (strict), Preact,
@preact/signals, Vite and xterm.js. The CSS is hand-written and has no UI framework.
The build goes to `../internal/app/webui/dist`, which `csd-app` embeds with `go:embed`. The tracked
`dist/.keep` placeholder is recreated (0 bytes) after every build.

The UI targets desktop: it is dense and keyboard-driven, and supports Light/Dark/Auto themes. It
codes against the contract in `docs/02-interfaces.md` §5 and mirrors the JSON types in `internal/contracts`.

## Scripts

| Command | What it does |
|---|---|
| `npm ci` | Installs dependencies (the lockfile is committed) |
| `npm run dev` | Starts the Vite dev server on :5173 and proxies `/api` and `/mcp` (incl. WebSocket) to `CSD_API_TARGET`, default `http://127.0.0.1:8080` |
| `npm run dev:mock` | Starts the Vite dev server with a **built-in fake backend**: adapters, devices, groups, USB tree and events, plus an echoing terminal stream. No backend or hardware needed |
| `npm run build` | Bundles into `../internal/app/webui/dist` (Vite only strips types; run `typecheck` for type errors) |
| `npm run typecheck` | Runs `tsc --noEmit` for the app, tests, `vite.config.ts` and `mock/` |
| `npm test` | Runs the vitest unit and component tests (jsdom) |
| `npm run coverage` | Runs the tests with v8 coverage |

`make web` in the repo root runs `npm ci && npm run build`.

Note: `docs/02-interfaces.md` §3 assigns 8080 to `csd-recovery`. Point the proxy at `csd-app` with,
for example, `CSD_API_TARGET=https://192.0.2.10 npm run dev`.

### Mock mode

`mock/plugin.ts` is a Vite `configureServer` middleware. It serves `/api/v1/*` from in-memory state
(`mock/state.ts`). It handles WebSocket upgrades only for `/api/v1/sessions/*/stream`, so Vite's HMR
socket is left alone. The fake terminal behaves like this:

- It echoes typed characters and answers `get system status`, `show …`, `colors` and `flood`.
- It emits link up/down chatter.
- It keeps a ring of frames, so reconnect/resume and gaps can be exercised.

Typing `execute factoryreset` through REST input returns a 202 `approval_required` envelope. The
fixtures use only RFC 5737 addresses and fake serials (`FT000001`). The mock code is never imported
from `src/`, so it cannot end up in the bundle.

## Structure

```
src/
  api/          types.ts (JSON mirror of internal/contracts), client.ts (typed REST client,
                error envelope incl. 2xx envelopes, Idempotency-Key, X-CSD-Client headers),
                clientId.ts (persistent X-CSD-Client-Id, shared with the WS client_id)
  stream/       stream.ts: WebSocket JSON stream client (hello/rx/tx/ev; in/resize/ping),
                auto-reconnect with backoff, resume from last seq, duplicate drop, gap detection,
                10 s ping + dead-socket detection. DOM-free, with injectable WebSocket and timers
  layout/       model.ts: immutable tabs/splits/N×M grid tree (split, grid, swap, resize, remove,
                cycle, validate/parse), store.ts: WorkspaceStore interface + localStorage implementation
  palette/      intent.ts (offline natural-language → action sequence), fuzzy.ts, Palette.tsx
  shortcuts/    shortcuts.ts: configurable bindings, platform-aware (Mod = Cmd/Ctrl), conflict check
  state/        signals: data (adapters/devices/groups/sessions), workspace, broadcast (fan-out
                plan), popouts, settings (+ theme binding), toasts, commands (palette/shortcut/intent
                executor), services (DI seam for tests)
  terminal/     controller.ts (one xterm + one stream; detached DOM element re-parented on layout
                changes so scrollback survives), registry.ts (controllers + broadcast input router),
                TerminalPane.tsx (toolbar, overlays, search, context menu), Workspace.tsx (tabs,
                splits, dividers, grid picker), sessionActions.tsx, timestamps.ts (RX line gutter),
                SerialSettingsDialog.tsx, ExportDialog.tsx, clipboard.ts
  views/        Adapters, USB topology, Devices & Groups, Sessions, Workspaces, Events, Health,
                registry.ts (sidebar + hash aliases), FeatureView.tsx (lazy feature mount),
                Placeholder.tsx (later milestones, e.g. Captures)
  features/     feature pages built separately: configs, files, network, ops, policy,
                settings, workflow-editor (its page is the named export WorkflowEditorPage
                in WorkflowEditorPage.tsx; see FEATURE_ENTRIES in FeatureView.tsx). Each `features/<name>/index.tsx`
                default-exports its page; FeatureView finds them with `import.meta.glob`, so a
                missing page shows a placeholder and each present one is its own lazy chunk.
                `features/terminal-plus` is a library for terminal panes (index.ts), not a page;
                `terminal/plus.tsx` wires it into every pane as a lazy chunk
  ui/           in-app dialogs (never window.alert/confirm/prompt), settings modal, icons, toasts
  test/fakes.ts routable fake backend for the real ApiClient, fake xterm, fake stream
mock/           dev-only fake backend (Vite plugin)
```

## Behaviour notes

- **Client identity.** The same id goes in `X-CSD-Client-Id` and in the WS `client_id`, and is
  persisted in localStorage. Pop-out windows share it. The broker matches the exclusive TX owner
  and config-lock holder by this id, and WS pings keep the lock lease alive.
- **Stream.** Only `rx` frames are rendered. `tx` frames advance the sequence number, but are not
  drawn because the device already echoes input. Input typed while disconnected is dropped, not
  queued, and the pane says so. Bytes go to xterm as `Uint8Array`, or, while vendor highlighting is on, through the highlighter's streaming `TextDecoder`. Either way, UTF-8 split across frames is handled.
- **Broadcast.** Broadcast needs both the global toggle and a selected source pane. Input typed into
  a selected pane fans out to the other selected panes' sessions. Panes are skipped when their
  session is duplicate, empty or not writable under its TX mode. While broadcast is on, the UI shows
  a striped red banner, a pulsing top-bar button, red pane borders and a per-pane "BROADCAST → N" strip.
  Multi-line pastes ask for confirmation.
- **BREAK.** BREAK always asks for confirmation and warns about ROM monitor. It has no default shortcut.
- **Pop-out.** A terminal can open in its own window at `/popout/session/:id`. The parent
  tracks it through `window.closed` polling plus a BroadcastChannel, and shows a placeholder in the
  pane. After a reload it offers to reopen the windows, because browsers only allow `window.open`
  from a user gesture.
- **Workspaces.** Named workspaces are stored on the server (`/api/v1/workspaces`, the whole
  serialised `Workspace` goes into the opaque `layout` field) by `ApiWorkspaceStore`.
  localStorage is the cache and the fallback: when the API answers 404/405/5xx or the
  network fails, saves go to localStorage and are marked pending, then uploaded on the next
  successful list. The server list is authoritative; cached entries deleted on the server
  are pruned. The live auto-saved layout stays per-browser (never sent to the server).
- **Feature routes.** View ids are the feature names (`#/files`, `#/network`, `#/ops`, …).
  `approvals` (`#/approvals`, the id features link to) renders the Policy page on its Approvals
  tab (`VIEW_PROPS` passes `initialTab`). `settings` renders the Settings feature, falling back to
  the built-in page when the module is absent. `#/workflows` opens the workflow editor (alias `#/workflow-editor`); `#/macros` opens it on its
  Macros tab.
- **Terminal plus.** On first pane mount `terminal/plus.tsx` is imported. Per pane it reads the
  session vendor (`GET /sessions/{id}/vendor`), loads `GET /vendors/{id}/highlight` (generic rules
  otherwise) and routes RX output through the streaming highlighter (`TermController.setRxWriter`).
  Keystrokes feed the command-assist line model (`addInputTap`; `POST /cli/complete`); its popup
  takes Tab / arrows / Esc / Ctrl+Space (`setKeyHook`). The pane toolbar opens the CLI library
  (`GET /cli/search`; Insert/Send go through the broadcast router), and the More menu opens replay
  (`/sessions/{id}/replay/meta|frames`), log search (`POST /logs/search`) and the server log export
  (text/raw/csl/asciicast, time range or `bookmark_from/to`, with `client=web&client_id`).
  Highlighting is on and command assist is off by default (its popup takes Tab / arrows / Esc); both toggles are remembered per browser, and a reconnect or gap invalidates the assist's line model.
- **Wi-Fi settings.** `features/settings/wifiWire.ts` maps the agent shapes (wificlient / wifiap, as
  proxied by csd-app) to the view models, and builds every request from an explicit field list,
  because the agent rejects unknown fields. AP profiles live at `/services/wifiap/profiles/{id}`.
  They are created with PUT under an id derived from the name (never overwriting an existing one),
  need a country, and offer WPA2/WPA3 only. The fallback AP is `config.fallback{…}` with Go
  durations; its passphrase goes as `ap_passphrase` or `ap_passphrase_ref`. Bulk import is sent in
  batches of 32. The dev mock (`mock/settings.ts`) is just as strict.
- **Toolbar menus** (LOCK, ⋯) render in a portal (`ui/Popover.tsx`, fixed position), so the
  28 px `overflow: hidden` pane header never clips them. Esc/Tab close, arrows/Home/End move,
  focus returns to the button.
- **Config lock lease.** The server renews our lease on WS ping, so a lease held by this client is
  never aged out locally while the stream is connected (`lockState(…, live)`). While any lock
  exists the pane refetches the session every 15 s, and again after a reconnect.
- **Logging toggle / serial settings** report the session the server returns (`PUT …/logging`,
  `PUT …/settings`). A stop request the broker overrides explains why. The pane header shows the
  live `Session.settings`, falling back to the adapter default.
- **Health.** Operations → Health is the one health page (`#/health` is an alias). It adapts the
  real `internal/app/health` Dashboard JSON (`features/ops/healthWire.ts`) and edits the server's
  thresholds object as-is. Captures (`#/captures`) open the Network page's Captures tab.
- **Times.** Go's zero `time.Time` renders as "—" everywhere, and as "never" for trigger
  last-fired.
- **Shell widgets.** `<ApprovalBadge/>` (top bar) and `<PendingChangesBanner/>` (under the
  broadcast banner, on every view) load lazily from their own files via `LazySlot`. The banner is
  re-checked on every navigation, so it also appears after reloading on a new listener address.
- **Mock mode** also mounts the feature mocks: `networkMock()` and `filesMockPlugin()` before
  `mockBackend()` in `vite.config.ts`, and `opsMiddleware()`, `terminalPlusMock()`, `createSettingsMock()` and `createPolicyMock()` inside it.
- **2xx bodies with `error`.** Only `{"error":…}` on its own, or a 202 `approval_required`, is
  treated as an error. A resource that has an `error` field (a failed job or run) is data.
- **Layout.** The layout is saved to localStorage, debounced. Each pane remembers its session
  *target*, so a layout restored after a broker restart reopens the sessions.

## Bundle size

At this commit (`npm run build`): the initial load is JS 575 KB minified / **162 KB gzip** (xterm.js
is about 2/3 of that) plus CSS 29 KB / 6.6 KB gzip, about **169 KB gzip**, against a budget of 400 KB.
Feature pages are lazy chunks (network 30 KB, ops 23 KB, files 12 KB, configs 8 KB gzip).
CodeMirror is a separate `cm` chunk (107 KB gzip) that only the files chunk loads.

## Contract status

The backend closed the gaps the M1 frontend had guessed:

| Topic | Contract now used |
|---|---|
| Groups | `contracts.DeviceGroup{id, name, description?, labels?}`; `Device.groups` holds group ids (names are still accepted for old data) |
| `GET /api/v1/system/info` | `{version, hostname, platform, arch, go_version, started_at, uptime (Go duration), uptime_seconds, timezone}`. Health prefers `uptime_seconds` |
| `GET /api/v1/health` | `{status: ok\|degraded\|down, components: Health[]}` (a bare `Health` is still accepted) |
| Display timezone | `system/info.timezone`, overridable in Preferences |
| DTR/RTS state | `Session.lines {dtr, rts}` seeds the toggles (hello and session refresh); `lines_changed` events still update them; `?` while absent |
| Broadcast id | `{"t":"in","d":…,"bid":…}`; one `bid` per fan-out, the same on every target session; local input has none |
| Pagination | `?cursor=` / `next_cursor` |
| Config-lock acquire | `POST … {ttl?}`; heartbeat via WS ping or `PUT config-lock` |
| Workspaces | `GET/PUT/DELETE /api/v1/workspaces[/{id}]`, ids `[A-Za-z0-9._:-]{1,128}` (client-chosen) |
| SPA fallback | served by `csd-app` for `/popout/*` |
| Log download | `GET /sessions/{id}/log?…&client=web&client_id=<id>` (downloads cannot set headers) |
| Bookmarks | `GET /sessions/{id}/bookmarks` → `Page<Bookmark>` |

Remaining notes:

1. **Event severity filter.** `internal/app/events/http.go` names it `min_severity` (not
   `severity_min`); `EventQuery` uses the server name.
2. **Feature areas** (Macros/Workflows incl. the graphical workflow editor, Network tools, Files
   + editor + diff, Approvals/ops, Policy) live in `src/features/*` and own their API calls.
