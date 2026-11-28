# Log search API (§20)

`logsearch.Handler` searches stored console logs (`.csl` + `.idx`) and live session buffers with plain
text or RE2 regular expressions plus built-in presets. Mount it with `(*Handler).Register(mux)`:

```
POST /api/v1/search            Query -> Result
GET  /api/v1/search/presets    -> {"items":[Preset]}
```

The search is inline and synchronous. Every query is bounded, so it never runs as a job.

## Wiring

```go
s := &logsearch.Searcher{
    Dir:     "/var/lib/csd/logs",            // logs root (doc 12 §1.2)
    Catalog: logsearch.FSCatalog{Dir: dir, DeviceOf: deviceOfOwnerKey}, // or a DB-backed Catalog
    Live:    brokerRing,                      // implements LiveSource; nil disables live scope
}
h := logsearch.NewHandler(s)
h.Authorize = func(r *http.Request, action string) error { ... } // action "logs.search"
h.Register(mux)
```

MCP `search_logs` should call `Searcher.Run(ctx, clientKey, q)`, so that it shares the HTTP Limiter.

| Interface | Purpose |
|---|---|
| `Catalog` | Lists stored sessions oldest first, with owner key, adapter id and device id, for scope filters. `FSCatalog` walks the logs directory. A DB implementation can use `session_history` and `log_segments` (doc 05). |
| `LiveSource` | `ReadLive(ctx, sessionID, maxBytes) ([]contracts.Frame, error)` returns the newest ring frames, oldest first. This is the broker ring behind `GET /sessions/{id}/output`. |

## Query

```json
{
  "scope": {
    "live_sessions": ["01J..."],
    "session_ids": ["01J..."], "owner_keys": ["01JADAPTER...", "ssh-<profile>"],
    "adapter_ids": ["01JADAPTER..."], "device_ids": ["01JDEVICE..."],
    "since": "2026-11-28T10:00:00Z", "until": "2026-11-28T12:00:00Z"
  },
  "query": "link down",
  "regex": false,
  "case_insensitive": true,
  "presets": ["ipv4", "error"],
  "context": 2,
  "max_results": 200,
  "include_tx": false,
  "timeout": "10s",
  "cursor": ""
}
```

| Field | Meaning |
|---|---|
| `scope` | Empty lists do not filter. Stored logs are searched unless `live_sessions` is the only selector set. When both are set, live hits come first. `device_ids` needs a Catalog that knows devices; `FSCatalog` without `DeviceOf` rejects it. |
| `query` | Plain text by default. With `regex:true` it is RE2 syntax, which runs in linear time with no backtracking. Maximum 1024 bytes. Either `query` or at least one preset is required. |
| `case_insensitive` | Plain text is matched as `(?i)` plus `QuoteMeta(query)`. Regexes get a `(?i)` prefix. |
| `presets` | One or more of the built-in presets below. A line matches if the query **or** any preset matches. |
| `context` | Lines before and after each hit, 0–10. |
| `max_results` | 1–1000 hits per page. The default is 200. |
| `include_tx` | Also search TX input. Each TX record is one line with `dir:"tx"`. |
| `timeout` | Per-query deadline. The default is 10 s, and values above 30 s are clamped to 30 s. |
| `cursor` | The `next_cursor` from the previous page. It must be sent with the same query, otherwise the response is `invalid_argument`. |

Lines are assembled from RX bytes with stateful handling:
- ANSI/VT escape sequences are stripped, including CSI, OSC, DCS and two-byte ESC sequences, even when a sequence is split across records;
- CR and other C0 controls are dropped, TAB becomes a space, and BS/DEL delete the previous byte;
- a line is at most 4096 bytes and longer lines are split;
- a gap or other event record discards the partial line.

## Presets

| Name | Matches |
|---|---|
| `ipv4` | Dotted quads with each octet ≤ 255, plus an optional `/prefix` |
| `ipv6` | Full and compressed forms, including IPv4-mapped, plus an optional `/prefix`. Each candidate is validated with `netip.ParseAddr`, so times such as `10:00:00` do not match. |
| `mac` | `00:00:5e:00:53:01`, `00-00-5E-00-53-01`, `0000.5e00.5301`. The separators must be consistent. |
| `interface` | Cisco/Arista names (`Gi1/0/1`, `TenGigabitEthernet1/1`, `Po1`, `Vlan100`), FortiOS names (`port1`, `wan1`, `internal`), Junos names (`ge-0/0/0.0`, `xe-`, `ae1`, `irb`), and Linux names (`eth0`, `ens3`, `wlan0`, `br0`, `bond0`). |
| `error` | `error(s)`, `crash(ed)`, `panic`, `traceback`, `fatal`, `segfault`, `exception`, `oops`, `call trace`, `core dump`, `assertion failed` (whole words) |
| `serial` | Tokens of 8–20 upper-case letters and digits with at least 2 letters and at least 3 digits, e.g. `FT000001ABC` |

## Result

```json
{
  "hits": [
    {"session_id": "01J...", "owner_key": "01JADAPTER...", "adapter_id": "01JADAPTER...", "device_id": "",
     "ts": "2026-11-28T10:00:01Z", "dir": "rx", "line": "ERROR: link down on port1",
     "spans": [[0, 5]], "context": {"before": ["U-Boot 2026.01"], "after": ["ip 192.0.2.10 assigned"]}}
  ],
  "next_cursor": "eyJ2Ijox...",
  "truncated": true,
  "reason": "max_results",
  "stats": {"sessions_scanned": 1, "segments_scanned": 1, "bytes_scanned": 120, "lines_scanned": 4, "elapsed_ms": 3}
}
```

- `ts` is the timestamp of the record that holds the line's first byte.
- `spans` are byte offsets into `line`, merged and limited to 32.
- `line` and the context lines are cut to 1024 bytes, and a hit whose line was cut has `truncated:true`.
- Live hits have `live:true` and carry no owner or adapter information.
- `reason` is one of `max_results`, `deadline`, `scan_limit` (512 MiB of record data per query), `session_limit` (1000 sessions per query, or a truncated catalog) or `canceled`.
- `next_cursor` is present when the page stopped early and more data may follow. After `deadline` or `scan_limit`, the next page continues after the last line processed.
  - If the deadline fires before any line past the cursor is processed, the same cursor comes back. Retry with a longer `timeout` or a narrower scope.
  - If the deadline fires while the catalog is still being listed, there is no cursor at all.
- Before-context is not carried across pages, so the first hit of a page may have fewer `before` lines.

## Limits and concurrency

- A client may run **one search at a time**. The client is identified by `X-CSD-Client-Id`, or by the remote host when that header is absent; override this with `Handler.ClientKey`.
- **Two searches run globally.** A busy client or a full system gets `429 resource_limit` immediately, with `details.reason` set to `client_busy` or `global_limit`. Requests are never queued.
- Logs are streamed record by record from the `.idx` offset for `since`, found by binary search, and reading stops at the first record after `until`. Whole files are never loaded.
- The context is checked every 256 records, and a client disconnect cancels the search.
- `Limits` can change the defaults: `DefaultResults`, `MaxResults`, `MaxContext`, `DefaultTimeout`, `MaxTimeout`, `MaxScanBytes`, `MaxSessions`, `MaxLine`, `MaxHitLine`, `MaxLiveBytes` and `MaxLiveSess`.

## Cursor semantics

A cursor holds the session and the position of the last line consumed. The position is the timestamp of the record that **completed** the line, plus the line's ordinal among lines completed at that timestamp. A resumed page seeks to an index entry strictly before that timestamp, re-assembles from there and skips lines up to the cursor. That keeps positions stable across pages, across days and with RX and TX lines interleaved.

Two cases can still produce one duplicate or one missing hit at a page boundary:
- lines longer than `MaxLine` are split by size;
- the cursor's session disappears through retention, in which case the response is `invalid_argument` and the client starts over.

Records are assumed to be in time order within a segment, as `logwriter` writes them.
