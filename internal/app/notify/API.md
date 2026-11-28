# notify — webhook & ntfy notifications (§42, §76)

`New(ctx, Config{Secrets SecretResolver, Pub events.Publisher, Sub events.Subscriber, Store Persister,
Client, QueueSize:256, Workers:2, BaseBackoff:2s, MaxBackoff:5m, History:200})`, then `Run(ctx)`.
`*Service` implements `trigger.Notifier` (`Notify(ctx, targetID, ev)`).

- **Queue:** bounded; `Notify` never blocks. A full queue returns `resource_limit` and records a
  `dropped` delivery. Per-target sliding-window rate limit (`rate_max`/`rate_per`, default 30/min);
  over-limit deliveries are `rate_limited`.
- **Retries:** transport errors, 429 and 5xx are retried with exponential backoff (re-enqueued by
  timer, so workers never sleep) up to `max_retries` (default 3, max 10). Other 4xx, template and
  secret errors are permanent.
- **Status events:** final states publish `category=notify`, `type=notify.delivered|failed|dropped|rate_limited`
  with `data{delivery_id,target_id,event_id,attempts,status_code,error}`.
- **Routing:** with `Sub` set, every event is matched against enabled routes (`events.Filter`) and sent
  to their targets; `notify` events are never routed (no loops). Example health route:
  `{"name":"health","enabled":true,"filter":{"categories":["health"],"min_severity":"warning"},"targets":["ntg_…"]}`.
- **Secrets:** `token_ref` / `hmac_secret_ref` are resolved at send time through `SecretResolver`; the
  values are never stored on the target.

## Target JSON

```json
{"name":"ops hook","type":"webhook","enabled":true,
 "webhook":{"method":"POST","url":"https://hooks.example.org/csd","headers":{"X-Env":"lab"},
            "template":"{\"text\":\"${event.severity}: ${event.message}\",\"dev\":\"${event.device_id}\",\"raw\":${event.json}}",
            "token_ref":"vault:hook-token","hmac_secret_ref":"vault:hook-hmac","hmac_header":"X-CSD-Signature"},
 "rate_max":30,"rate_per":"1m","max_retries":3,"timeout":"10s"}
{"name":"phone","type":"ntfy","enabled":true,
 "ntfy":{"server":"https://ntfy.example.org","topic":"csd-lab","priority":0,"tags":["warning"],
         "token_ref":"vault:ntfy","title":"[${event.severity}] ${event.type}","message":"${event.message}"}}
```

Template placeholders: `${event.id|ts|severity|category|type|message|session_id|adapter_id|device_id|source}`
are inserted JSON-escaped (put them inside quotes). `${event.data.<key>}` inserts strings escaped and
other values as raw JSON. `${event.data}` and `${event.json}` insert raw JSON. A missing value outside
a string renders as `null`. Templates are validated on save. An empty template sends the event JSON.

- **Webhook request:** `Content-Type: application/json`, `X-CSD-Event-Id`, optional
  `Authorization: Bearer`, and `<hmac_header>: sha256=<hex HMAC-SHA256(secret, body)>`.
- **ntfy request:** `POST {server}/{topic}` with body = message, plus the headers `Title`,
  `Priority` (from severity when 0: critical 5, error/warning 4, notice/info 3, debug 2),
  `Tags` (configured tags + event category) and `Authorization: Bearer`.

## REST (`svc.Register(mux)`)

| Method | Path | |
|---|---|---|
| GET/POST | `/api/v1/notifications/targets` | list / create (201) |
| GET/PUT/DELETE | `/api/v1/notifications/targets/{id}` | |
| POST | `/api/v1/notifications/targets/{id}/test` | synchronous single attempt, no rate limit → `Delivery` |
| GET/POST | `/api/v1/notifications/routes` | |
| PUT/DELETE | `/api/v1/notifications/routes/{id}` | |
| GET | `/api/v1/notifications/deliveries?target_id=&limit=` | recent deliveries, newest first |
