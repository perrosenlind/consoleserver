# Replay and log export API (§17, §18, §19)

`replay.Handler` serves replay data from stored session logs (`.csl` + `.idx`). Mount it with
`(*Handler).Register(mux)`:

```
GET /api/v1/replay/{session_id}           asciicast v2 stream (doc 06 §5.3)
GET /api/v1/replay/{session_id}/meta      Metadata
GET /api/v1/replay/{session_id}/frames    FramesPage (seekable JSON frames)
GET /api/v1/replay/{session_id}/export    text | raw | csl | asciicast download
```

## Wiring

```go
st := &replay.Store{
    Dir:       "/var/lib/csd/logs",
    Resolver:  sessionHistoryResolver,   // LogKeyResolver; nil = replay.FSResolver{Dir} (walks owner dirs)
    Bookmarks: bookmarkAdapter,          // BookmarkLister; nil = no bookmarks / no bookmark ranges
}
h := replay.NewHandler(st)
h.Authorize = func(r *http.Request, action, sessionID string) error { ... } // "replay.read" | "replay.export"
h.Register(mux)
```

| Interface | Purpose |
|---|---|
| `BookmarkLister` | `ListBookmarks(ctx, sessionID) ([]contracts.Bookmark, error)`. Adapt `api.BookmarkRepo.ListBookmarks(ctx, id, ListQuery{})`. Bookmarks from another session are ignored. |
| `LogKeyResolver` | `LogKey(ctx, sessionID) (string, error)` returns the owner key (ADR-015). A DB implementation can use `session_history.owner_key`. |

The existing `GET /api/v1/sessions/{id}/log` (internal/app/api) can delegate to `Store.Export` to gain
`from_bookmark`/`to_bookmark`, `asciicast` and ANSI stripping. It needs `Store.ResolveRange` plus
`ContentType(format)` for headers.

## Metadata

`GET /api/v1/replay/{id}/meta`

```json
{"session_id":"01J...","owner_key":"01JADAPTER...","start":"2026-11-28T10:00:00Z","end":"2026-11-28T10:00:10Z",
 "duration_ms":10000,"size_bytes":412,"segments":1,
 "bookmarks":[{"id":"bm1","session_id":"01J...","ts":"2026-11-28T10:00:01Z","comment":"","created_by":"WEB","offset_ms":1000}]}
```

- `start` is the first record of the first segment.
- `end` is the largest timestamp in the tail of the last segment. The tail is decoded from the last `.idx` entry, so getting `end` never scans the whole file.
- `offset_ms` is relative to `start`. At most 1000 bookmarks are returned, sorted by time.

## Frames

`GET /api/v1/replay/{id}/frames?from_ms=3000&max_bytes=65536&tx=1&events=1`
`GET /api/v1/replay/{id}/frames?cursor=<next_cursor>`

| Param | Meaning |
|---|---|
| `from_ms` | Offset from `start`. The seek is a binary search over the `.idx` (O(log n) `ReadAt` calls) followed by decoding to the target. It is ignored when `cursor` is set. |
| `to_ms` | Optional end offset. |
| `cursor` | Continue after the previous page. |
| `max_bytes` | Payload budget per page: 64 KiB by default, 1 MiB at most. Records are never split, so a page always holds at least one frame. A page holds at most 4096 frames. |
| `tx`, `events` | Include TX frames (with `source`) and event frames (gap, settings_changed, bookmark, …). |

```json
{"session_id":"01J...","start":"2026-11-28T10:00:00Z",
 "frames":[{"t_ms":3000,"dir":"rx","data":"Y2Fmww=="},{"t_ms":5000,"dir":"event","event":{"type":"settings_changed","message":"baud 115200"}}],
 "bytes":4,"next_cursor":"eyJ2Ijox...","eof":false}
```

- `data` is base64-encoded raw terminal bytes. A UTF-8 character may be split across frames, so feed the bytes to the terminal unchanged.
- `t_ms` is relative to `start`, with sub-millisecond precision.
- `eof:true` means the end of the recording, or of `to_ms`, was reached. `next_cursor` is still set, so a player can poll a recording that is still growing.
- The player handles play, pause, speed (1x/2x/10x) and seek. A seek does not rebuild the screen state at the target time. For an exact screen, fast-forward from 0 without delays, or accept partial content until the next redraw.

## asciicast v2

`GET /api/v1/replay/{id}?from=RFC3339&to=RFC3339&seek=<ms>&to_ms=<ms>&tx=1&markers=1&cols=80&rows=24`

The output is [asciicast v2](https://docs.asciinema.org/manual/asciicast/v2/), which `asciinema play` and asciinema-player can play:
- The header is `{"version":2,"width":80,"height":24,"timestamp":<unix>,"title":"session <id>","env":{"TERM":"xterm-256color"}}`. The log does not record the terminal size, so `cols` and `rows` default to 80×24.
- RX becomes `[t, "o", text]`. With `tx=1`, TX becomes `[t, "i", text]`.
- With `markers=1`, bookmarks become `[t, "m", comment]` and session events become `[t, "m", "type: message"]`.
- `t` is in seconds relative to `from` (or `seek`), or to the first record when neither is given.
- A UTF-8 character split across records is held back and emitted whole. Invalid bytes become U+FFFD, because asciicast requires valid UTF-8.

## Export

`GET /api/v1/replay/{id}/export?format=text&from=&to=&from_bookmark=&to_bookmark=&timestamps=utc&tx=1&events=1`

| Param | Meaning |
|---|---|
| `format` | `text` (default, `text/plain`), `raw` (RX bytes, `application/octet-stream`), `csl` (a self-contained `.csl` stream, `application/vnd.csd.csl`, decodable with `logwriter.DecodeCSL`), or `asciicast` (`application/x-asciicast`) |
| `from`, `to` | An RFC 3339 range. An open side means the start or end of the session. |
| `from_bookmark`, `to_bookmark` | Bookmark ids of this session. They are resolved to timestamps and may be given in either order. A single bookmark bounds one side. Each is exclusive with `from` or `to` respectively. An unknown or foreign id returns `404`. |
| `timestamps` | For `text`: `none` (default), `utc`, `local`, or an IANA zone. Lines are prefixed `[2026-11-28 10:00:01.000]`. |
| `tx`, `events` | For `text`: `> [SOURCE] input` lines and `*** type message` event lines. For `asciicast`: `"i"` events and markers. |
| `keep_ansi` | For `text`: keep escape sequences. They are stripped by default (doc 12 §4.5). |
| `cols`, `rows` | For `asciicast`: the terminal size. |

The response has `Content-Disposition: attachment; filename="session-<id>.<txt|raw|csl|cast>"`.
Errors that occur before the first byte, such as a bad parameter or an unknown session or bookmark, return the JSON error envelope. An empty range returns `200` with an empty body.
