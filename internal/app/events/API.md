# events — system event service

Go: `EventStore` (`Publisher` + `Subscriber` + `Get`/`Query`/`Prune`); `MemStore` is the bounded
in-memory implementation (`Options{Capacity:10000, MaxAge, MaxSubscribers:64, OnEvict}`).

- `Publish` assigns `ID` (`ev_<16 hex seq>`, sortable) and `TS` (UTC) when empty, defaults
  `severity=info`, rejects empty `type` / unknown severity. It never blocks on subscribers.
- Retention: oldest events are evicted at `Capacity` or when older than `MaxAge`; evicted batches are
  handed to the `OnEvict` hook (durable archive). `Prune(olderThan)` is the scheduled-retention hook.
- `Subscribe(filter, buffer)` returns a bounded channel (default 64, max 4096). A slow subscriber
  loses events; `Subscription.Dropped()` and `Stats().Dropped` count them.
- `Filter`: `categories`, `types` (exact or `prefix*`), `min_severity`, `session_id`, `adapter_id`,
  `device_id`, `sources`, `text` (case-insensitive substring of message/type).

`restutil` (sub-package) holds the shared REST helpers (error envelope, status mapping, Principal).

## REST (`events.Register(mux, store)`)

| Method | Path | Notes |
|---|---|---|
| GET | `/api/v1/events` | `Page<Event>`. Query: `since=<id>`, `cursor`, `from`,`to` (RFC3339), `category`, `type`, `source` (comma lists), `min_severity`, `session_id`, `adapter_id`, `device_id`, `q` (text), `limit` (≤1000, default 100), `order=desc` |
| GET | `/api/v1/events/{id}` | one event; 404 if evicted |
| POST | `/api/v1/events` | `{severity,type,message,session_id,adapter_id,device_id,data}` → 201; category forced to `user`, source from the Principal |
| GET | `/api/v1/events/stream` | Server-Sent Events. Same filters as list. `?since=<id>` or `Last-Event-ID` replays retained events first. Frames: `id: <event id>` / `event: event` / `data: <Event JSON>`; `event: gap` with `{"dropped":N}` when the client fell behind; `: ping` every 15 s. 429 when the subscriber limit is reached. |
