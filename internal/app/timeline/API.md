# timeline — combined chronological view (§54)

`timeline.New(sources...)` merges `Source`s (one per `Kind`: `event`, `bookmark`, `syslog`,
`console`). Each source returns items in `[from,to)` sorted in the requested direction. The
timeline k-way merges them, ordered by `(ts, kind, id)`. It is opt-in and separate from the
terminal stream; console lines are **off by default** (`DefaultKinds = event, bookmark, syslog`).

Adapters:
- `EventSource{Store events.EventStore, ExcludeCategories}`
- `BookmarkSource{Lister BookmarkLister}`: `ListBookmarks(ctx, from, to, sessionIDs, limit)`
- `SyslogSource{Querier SyslogQuerier}`: `QuerySyslog(ctx, from, to, hosts, desc, limit) []StoredSyslog`
  (embeds `trigger.SyslogMessage` + `id`). Severity 0–2 → critical, 3 error, 4 warning, 5 notice,
  6 info, 7 debug.
- `ConsoleSource{Summarizer ConsoleSummarizer}`: `ConsoleLines(ctx, from, to, sessionIDs, desc, limit)`
  (ANSI-stripped lines from session logs; text truncated to 512 B)

Item: `{ts, kind, id, title, text, severity, session_id, adapter_id, device_id, host, data}`.

Pagination: `next_cursor` is an opaque time cursor (`ts|kind|id`). The next page continues strictly
after it in either direction, with no duplicates or gaps. Known limit: if one source has more than
`limit+16` items with the *same* nanosecond timestamp, some of them can be skipped.

## REST (`tl.Register(mux)`)

| Method | Path | |
|---|---|---|
| GET | `/api/v1/timeline` | `Page<Item>`. Query: `from`, `to` (RFC3339; `to` defaults to now), `kinds` (comma list), `session_id`, `device_id`, `host` (lists), `q` (text), `limit` (≤1000, default 200), `order=desc`, `cursor` |
| GET | `/api/v1/timeline/kinds` | available kinds and defaults |
