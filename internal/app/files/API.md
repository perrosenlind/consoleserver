# Files API (`/api/v1/files/*`)

Sandboxed file manager (§57) and text editor backend (§58) rooted at
`/var/lib/csd/files` (docs/02-interfaces.md §1). Mounted by `(*files.Manager).Register(mux)`.

Conventions follow docs/02-interfaces.md §5: JSON bodies, errors as
`{"error": contracts.Error}` (`not_found`→404, `invalid_argument`→400, `conflict`→409,
`forbidden`→403, `resource_limit`→429, `unavailable`→503), lists as `contracts.Page`.

## Paths

All paths are **relative** to the files root and slash-separated, passed in the `path`
(or `dir`) query parameter.

- Absolute paths, `..` components, backslashes, NUL bytes, invalid UTF-8 and paths over
  1024 bytes are rejected with `invalid_argument`.
- `""` and `"."` mean the root.
- The internal names `.csd-tmp*` and `.csd-trash` cannot be addressed at any depth. Each
  category holds its own `.csd-tmp/` and `.csd-trash/`, so renames never cross
  filesystems when a category is a separately mounted storage target.
- All I/O goes through `os.Root`. A symlink that points outside the root, absolute or
  relative, fails with `invalid_argument`. Symlinks inside the root are followed. Uploads
  never overwrite a symlink.
- Files can only be stored inside a category directory. Category directories cannot be
  created, moved or deleted through the API.

## Categories

| name | protected | contents |
|---|---|---|
| firmware | yes | firmware images |
| configs | yes | device configurations |
| pcap | no | packet captures |
| exports | no | exported logs and reports |
| scripts | yes | scripts |
| bundles | no | diagnostic bundles |
| misc | yes | other user uploads |

`protected: true` means retention must never purge the category. The storage package
enforces this.

## Types

```jsonc
// Entry
{"name":"fw.bin","path":"firmware/fw.bin","dir":false,"symlink":false,"size":123,
 "mod_time":"2026-01-02T03:04:05Z","mode":"-rw-r-----","category":"firmware",
 "protected":true,"language":"plaintext"}
// UploadResult = Entry + {"sha256":"<hex>"}
// TextFile
{"path":"configs/r1.cfg","content":"...","etag":"\"<32 hex>\"","language":"config",
 "size":12,"mod_time":"..."}
// Checksums
{"sha256":"...","md5":"...","sha1":"..."}    // only the requested algorithms are set
// TrashItem
{"id":"20260102T030405Z-1a2b3c4d","path":"pcap/a.pcap","deleted_at":"..."}
```

## Endpoints

| Method & path | Purpose |
|---|---|
| `GET /api/v1/files/categories` | `Page<Category>` |
| `GET /api/v1/files/list?path=&cursor=&limit=` | `Page<Entry>`, sorted by name. `limit` defaults to 500 (max 5000). `next_cursor` is the last name returned. A single directory read is capped at 10 000 entries. |
| `GET /api/v1/files/stat?path=` | `Entry` |
| `GET\|HEAD /api/v1/files/download?path=[&inline=1]` | Streams the file. Supports `Range`, `If-Range` and `If-Modified-Since` (`http.ServeContent`). Sent as `application/octet-stream` with `Content-Disposition: attachment`. `ETag` is set to the SHA-256 when it is cached. |
| `PUT /api/v1/files/upload?path=&overwrite=1` | Raw request body, streamed to disk. Optional `X-Expected-SHA256` header. Returns 201 with `UploadResult`. |
| `POST /api/v1/files/upload?dir=&overwrite=1` | `multipart/form-data`: each `file` part is streamed to `dir/<basename>`, up to 64 parts. Returns 201 with `Page<UploadResult>`. |
| `POST /api/v1/files/mkdir` | `{"path","parents"}` → 201 `Entry` |
| `POST /api/v1/files/move` (alias `/rename`) | `{"from","to","overwrite"}` → `Entry` |
| `DELETE /api/v1/files?path=&recursive=1&permanent=1` | 204. With trash enabled and no `permanent`, the entry is moved to the trash. |
| `GET /api/v1/files/checksum?path=&algo=sha256,md5,sha1` | `Checksums` (default algorithm: sha256) |
| `GET /api/v1/files/text?path=` | `TextFile` and an `ETag` header. `If-None-Match` returns 304. |
| `PUT /api/v1/files/text?path=` | `{"content","etag"}` or an `If-Match` header → `TextFile` |
| `GET /api/v1/files/trash` | `Page<TrashItem>` |
| `POST /api/v1/files/trash/{id}/restore` | `Entry`. Returns 409 if the original path is occupied. |
| `DELETE /api/v1/files/trash?older_than=720h` | `{"removed":N}`. Omit `older_than` to remove all items. |

## Semantics

- **Uploads are atomic.** Data streams into `<category>/.csd-tmp/`, is fsynced, and then:
  - with `overwrite`, is renamed over the destination;
  - without it, is hard-linked into place, which fails if the destination exists, so there
    is no clobber race. Where hard links are unsupported (FAT/exFAT, CIFS), it falls back
    to an existence check followed by a rename, which leaves a small race window.

  Readers never see a partial file. Cancellation, a read error, exceeding the size limit
  (`resource_limit`, default 4 GiB) or a checksum mismatch (`invalid_argument`, with
  `details.sha256`) leaves the destination untouched. Stale temp files are removed at
  startup.
- **Moves across storage targets.** When a rename fails with EXDEV, a regular file is
  copied through the atomic upload path and the source is then removed. Directories cannot
  be moved across targets (`invalid_argument`).
- **Checksums** are computed in one streaming pass for all requested algorithms. MD5 and
  SHA-1 exist only because vendor firmware portals publish them.
  - Results go into a bounded LRU cache keyed by (path, size, mtime), so a changed file
    never returns a stale digest.
  - A result is only cached if the file did not change while it was hashed.
  - Uploads prime the cache with their SHA-256.
- **Text editing:**
  - Files are capped at 5 MiB and must be UTF-8 without NUL; otherwise `invalid_argument`.
  - The ETag is the first 128 bits of the content's SHA-256, quoted.
  - `etag`/`If-Match` controls the write:
    - absent: create only (409 if the file exists);
    - `"*"`: unconditional write;
    - a specific value: it must match the current ETag, otherwise 409 with `details.current_etag`.
  - Writes are serialized, and the replace uses the atomic upload path.
- **Language detection** is by extension or well-known file name: yaml, json, toml, ini,
  xml, html, markdown, shell, python, javascript, typescript, lua, go, csv, tcl, config
  (`.conf/.cfg`), log, jinja, routeros, sql, makefile, dockerfile. Anything else is
  `plaintext`.

## Go API

The Go interface is `files.New(Config)` and the `*Manager` methods: `List`, `Stat`,
`Mkdir`, `Upload`, `Open`, `Move`, `Delete`, `Checksum`, `LoadText`, `SaveText`,
`ReadText`, `ListTrash`, `Restore`, `EmptyTrash`, `Categories` and `CategoryOf`, plus
`CleanPath`, `DetectLanguage`, `ETagOf`, `ParseAlgos`, `HTTPStatus`, `WriteError` and
`WriteJSON`. `ReadText(ctx, path) (string, error)` satisfies `diff.Source`.
