# Transfer API

File-transfer clients (§61) and servers (§60). Mounted by `(&transfer.Handler{Jobs, Services}).Register(mux)`.
Error envelope and status mapping are the same as in `internal/app/files/API.md`.

## Client transfers (async jobs)

| Method & path | Purpose |
|---|---|
| `POST /api/v1/transfers` | Submits a `Request` and returns 202 with a `Job`. Returns 429 when the queue is full. |
| `GET /api/v1/transfers` | `Page<Job>`, newest first. Bounded history: 100 finished jobs by default. |
| `GET /api/v1/transfers/{id}` | `Job` with live `bytes`/`total` |
| `DELETE /api/v1/transfers/{id}` | Cancels a job (204). The job ends in state `canceled`. |

```jsonc
// Request (no secrets; credentials are referenced)
{"protocol":"tftp|ftp|ftps|ftps-implicit|sftp|scp", "direction":"get|put",
 "host":"192.0.2.10", "port":69,                       // default per protocol
 "remote_path":"/fw/image.out", "local_path":"firmware/image.out", "overwrite":false,
 "credential_ref":"vault:fgt-admin", "username":"admin",   // username overrides the credential's
 "source_address":"198.51.100.2" | "interface":"eth1",     // bind the local side
 "timeout":"30m", "connect_timeout":"15s", "idle_timeout":"60s",
 "rate_limit":1048576,                                     // bytes/s, 0 = unlimited
 "host_key_fingerprint":"SHA256:...", "insecure_ignore_host_key":false,   // ssh (one is required)
 "tls_insecure_skip_verify":false, "tls_server_name":"",   // ftps
 "block_size":1428}                                        // tftp (RFC 2348)

// Job
{"id":"xfer-…","state":"queued|running|succeeded|failed|canceled","request":{…},
 "source":"REST|WEB|MCP|WORKFLOW","bytes":123,"total":456,"error":{contracts.Error},
 "created_at":"…","started_at":"…","finished_at":"…"}
```

- `local_path` is resolved inside the files root (same rules as the files API). A `get`
  is stored atomically: a failed or cancelled transfer leaves no partial file.
- **Source binding:** `source_address` must be a local IP. `interface` picks the first
  non-link-local address of the target's family. TFTP binds the UDP socket. FTP binds the
  control connection and every data connection.
- **Credentials:** `credential_ref` is resolved by `CredentialProvider` at run time.
  `Credential` redacts itself in `fmt` output, and provider errors are never echoed. FTP
  without a credential logs in as anonymous. SSH accepts password, keyboard-interactive
  and private keys (optionally passphrase-protected).
- **SCP** uses the legacy rcp protocol (`scp -t` / `scp -f`) over an SSH session, single
  file, non-recursive. `sftp` is preferred where supported.
- **Concurrency and errors:** at most 2 jobs run at once and 16 can be queued or running
  (both configurable). Timeouts map to `unavailable`.

## Servers

| Method & path | Purpose |
|---|---|
| `GET /api/v1/transfer/services` | `Page<ServiceStatus>` |
| `POST /api/v1/transfer/services[?start=0]` | Body is a `ServerConfig` → 201 `ServiceStatus`. The service is started unless `start=0`. |
| `GET /api/v1/transfer/services/{name}` | `ServiceStatus` |
| `POST /api/v1/transfer/services/{name}/start` | `ServiceStatus` |
| `POST /api/v1/transfer/services/{name}/stop` | `ServiceStatus` |
| `DELETE /api/v1/transfer/services/{name}` | Stops and removes the service (204) |

```jsonc
// ServerConfig
{"name":"fw-tftp", "protocol":"tftp|http|https|ftp|ftps|ftps-implicit|sftp",
 "bind":["192.0.2.1:69"]  |  "interfaces":["lab0"], "port":69,
 "allow_all_interfaces":false,        // required for 0.0.0.0 / ::
 "root":"firmware",                   // chroot, relative to the files root
 "persistent":false, "duration":"1h", // temporary services stop themselves
 "allow_upload":false, "upload_quota":0, "max_file_size":0,
 "users":[{"username":"alice","password_ref":"vault:alice","authorized_keys":["ssh-ed25519 …"],"read_only":false}],
 "anonymous":false, "listing":false,
 "tls_cert_file":"", "tls_key_file":"", "passive_ports":[50000,50100],
 "idle_timeout":"5m", "max_conns":16}

// ServiceStatus
{"name","protocol","state":"stopped|running|failed","persistent","listening":["192.0.2.1:69"],
 "started_at","expires_at","error","downloads","uploads","bytes_uploaded","upload_quota","config":{…}}
```

### Security model

- **Binding.** Only explicit IP addresses are accepted; host names are refused. An empty
  host or a wildcard host is refused unless `allow_all_interfaces` is set.
  - `interfaces` are resolved to their addresses at start time.
  - **TFTP** runs in single-port mode, so every transfer stays on the bound socket.
  - **FTP** passive data sockets bind the control connection's local IP and accept only
    the control peer. Active mode (PORT/EPRT) is not implemented.
- **Chroot.** Each service serves `root` through `os.Root`. Lexical `..` cannot climb
  above the chroot, and symlinks pointing outside it fail.
- **Uploads.** Disabled by default. `allow_upload` also governs delete, rename and mkdir.
  - Data goes to `.csd-part-*` temp files, which are hidden and cannot be addressed, and
    is renamed into place when complete.
  - `max_file_size` is per file. `upload_quota` covers one run of the service; bytes from
    failed uploads are released again.
  - On SFTP, a handle whose writes failed is discarded on close.
- **Authentication:**
  - Passwords are fetched from the `CredentialProvider` (`Credential.Password`) and
    compared in constant time. A failed login is delayed by 200 ms.
  - HTTP uses Basic auth when users are configured. With `anonymous`, unauthenticated
    access is read-only.
  - FTP `anonymous` is read-only.
  - SFTP/SCP require a user. `authorized_keys` and `read_only` are honoured.
  - TFTP has no authentication.
- **TLS:**
  - FTPS requires `AUTH TLS` before `USER`, and `PROT P`.
  - Plain FTP offers `AUTH TLS` only when a certificate is configured.
  - Implicit FTPS wraps the listener.
  - HTTPS and FTPS without a configured certificate use a self-signed ECDSA P-256
    certificate, persisted at `<state_dir>/tls/<name>.{crt,key}`.
- **SSH.**
  - The host key is ed25519, generated once at `<state_dir>/ssh/<name>_ed25519_key`
    (mode 0600) and stable across restarts.
  - Only `session` channels are accepted, with the `sftp` subsystem or `scp -t|-f` exec.
    Shells, other commands and forwarding are refused.
- **Persistence.** Persistent configs are saved through a `ConfigStore` (`FileConfigStore`
  writes JSON atomically). `ServiceManager.Restore` re-creates and starts them at boot.
- **Ports.** Default ports are privileged and need `CAP_NET_BIND_SERVICE` (see `doc.go`).
  An EACCES on a port below 1024 is reported as `forbidden` with that hint.

## Go API

| Area | Exports |
|---|---|
| Clients | `Client{Creds, Store, Interfaces, Log}.Run(ctx, Request, *Progress)`, `FilesStore{*files.Manager}` |
| Jobs | `NewJobManager(*Client, JobManagerConfig)` with `Submit`, `Get`, `List`, `Cancel`, `Wait`, `Close` |
| Servers | `NewServiceManager(ManagerConfig)` with `Create`, `Start`, `Stop`, `Delete`, `Get`, `List`, `PersistentConfigs`, `Restore`, `Close` |
| Interfaces | `CredentialProvider`, `LocalStore`, `Service`, `ConfigStore`, `Interfaces` |
| Helpers | `ValidateBind`, `DefaultPort`, `DefaultServerPort`, `LoadOrCreateHostKey`, `HostKeyPath`, `NewLimiter`, `NewQuota`, `NewProgress`, `StaticCredentials`, `CredentialFunc` |
