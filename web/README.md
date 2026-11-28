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
                placeholders for later milestones (Macros, Workflows, Network, Files, Captures)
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
  queued, and the pane says so. Bytes go to xterm as `Uint8Array`, so split UTF-8 is handled.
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
- **Layout.** The layout is saved to localStorage, debounced. Each pane remembers its session
  *target*, so a layout restored after a broker restart reopens the sessions.

## Bundle size

At this commit (`npm run build`): JS 567 KB minified / **159 KB gzip** (xterm.js is about 2/3 of
that) and CSS 29 KB / 6.6 KB gzip. That is about **166 KB gzip total**, against a budget of 400 KB.

## Contract gaps (provisional frontend types)

These are guessed in `src/api/types.ts` and marked `PROVISIONAL`:

1. **`Group` type.** It is missing from `internal/contracts`. The UI assumes `{id, name, description?}`
   and full CRUD at `/api/v1/groups[/{id}]`. `Device.groups` is ambiguous (ids or names?), so
   the UI accepts both.
2. **`GET /api/v1/health` and `GET /api/v1/system/info`.** No response shapes are defined. The UI
   accepts a `Health` or `{status, components: Health[]}`, and expects
   `SystemInfo{version, hostname, platform, uptime, timezone?}`.
3. **Display timezone.** It is not exposed. The UI reads `system/info.timezone` if present, and
   otherwise falls back to the browser zone; users can override it in Preferences.
4. **DTR/RTS state.** There is no way to read the current DTR/RTS state. Toggles show `?` until set,
   or until a `lines_changed` event carries `data.dtr/rts`. Suggested fix: a `lines` field on
   `Session`, or `GET /sessions/{id}/lines`.
5. **`broadcast_id`.** The WS protocol has no `broadcast_id`; `TXRequest` has one. Broadcast sends
   plain `in` messages to each session. Suggested fix: an optional `"bid"` on `{"t":"in"}`.
6. **Pagination cursor.** The cursor query parameter name is unspecified. The UI sends `?cursor=`.
7. **Config-lock acquire.** The body is `{ttl?}` and the principal comes from headers. Heartbeat
   relies on WS ping as documented, and `PUT config-lock` is available too.
8. **Workspaces API.** Not in M1. `WorkspaceStore` is the seam for an `ApiWorkspaceStore`.
9. **Server SPA fallback.** `csd-app` must serve `index.html` for client routes, at least
   `/popout/session/*`, and must not rewrite `/api/*` or `/assets/*`.
10. **Bookmark list.** The UI uses `GET /sessions/{id}/bookmarks` as a `Page<Bookmark>`, for
    exporting between bookmarks.
