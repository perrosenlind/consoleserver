# Diff API

`POST /api/v1/diff` compares two texts (§59, §65). Each side is a file from the file manager
(sandbox-relative path under `/var/lib/csd/files`) or inline text. The handler is
`diff.Handler`; mount it with `(*Handler).Register(mux)`.

## Request

```json
{
  "left":  {"path": "configs/fgt-lab-a/2024-01-01.conf", "label": "before"},
  "right": {"text": "config system global\n    set hostname \"FGT-LAB-B\"\nend\n"},
  "ignore_whitespace": false,
  "ignore_comments": true,
  "vendor": "fortinet",
  "comment_patterns": ["^\\s*set uuid "],
  "context": 3,
  "format": "side_by_side"
}
```

| Field | Meaning |
|---|---|
| `left`, `right` | Exactly one of `path` or `text` per side. `label` is optional and defaults to the path, or to `left`/`right` for text. |
| `ignore_whitespace` | Compare lines with whitespace runs collapsed and leading/trailing whitespace dropped. The rows still show the original text. |
| `ignore_comments` | Leave whole-line comments out of the comparison. They are still returned as rows with `"ignored": true` and are not counted as changes. |
| `vendor` | Comment preset: `generic` (`#`, `;`, `//`, `!`), `fortinet` (`#`), `cisco` (`!`), `arista` (`!`), `juniper` (`#` and one-line `/* … */`), `mikrotik` (`#`), `linux` (`#`). Accepted aliases: `fortigate`, `fortios`, `ios`, `ios-xe`, `nxos`, `asa`, `eos`, `junos`, `routeros`. |
| `comment_patterns` | Extra Go regexes, at most 32, each at most 1024 bytes. When this is set and `vendor` is empty, only these patterns are used. When both are empty, `generic` is used. |
| `context` | Number of context lines in unified output. The default is 3 and the range is 0–10000. |
| `format` | `side_by_side` (default) or `unified`. |

Lines are split on `\n` with a trailing `\r` removed, so CRLF device output compares equal to LF.

## Response: `side_by_side`

```json
{
  "rows": [
    {"op": "equal",  "left_no": 1, "right_no": 1, "left": "config system global", "right": "config system global"},
    {"op": "modify", "left_no": 2, "right_no": 2,
     "left": "    set hostname \"FGT-LAB-A\"", "right": "    set hostname \"FGT-LAB-B\"",
     "left_spans":  [{"op":"equal","text":"    set hostname \"FGT-LAB-"},{"op":"remove","text":"A"},{"op":"equal","text":"\""}],
     "right_spans": [{"op":"equal","text":"    set hostname \"FGT-LAB-"},{"op":"add","text":"B"},{"op":"equal","text":"\""}]},
    {"op": "remove", "left_no": 3, "left": "#buildno=1517", "ignored": true},
    {"op": "add", "right_no": 4, "right": "    set timezone 28"}
  ],
  "stats": {"equal": 1, "added": 1, "removed": 0, "modified": 1, "ignored": 1},
  "identical": false,
  "approximate": false,
  "left_label": "before",
  "right_label": "right"
}
```

- `op` is `equal`, `add`, `remove` or `modify`. In a change region, each removed line is paired
  in order with an added line as a `modify` row. Lines left over after pairing become `remove` or `add` rows.
- `left_no` and `right_no` are 1-based. They are omitted for a side that the row does not have. `left` and `right`
  are omitted when they are empty, so use the line number to tell an empty line from a missing side.
- Only `modify` rows have spans. The words are split into word runs, whitespace runs and
  single punctuation characters, so an IP address is compared octet by octet. If a line is longer than 4096 bytes, or the
  diff has more than 20000 modify rows, the whole line becomes one span.
- `approximate: true` means the search hit its cost limit. The diff is still correct but may not be minimal.

## Response: `unified`

The JSON form is `{"unified": "--- before\n+++ right\n@@ -2 +2 @@\n-…\n+…\n", "stats": {…}, "identical": false}`.
If the request sends `Accept: text/plain`, the response is the bare patch text instead.
When the inputs are identical, `unified` is `""`. Ignored comment lines can appear inside a hunk as
`-`, `+` or context lines, but they never start a hunk on their own. No `\ No newline at end of file`
marker is emitted.

## Limits and errors

The body is `{"error": contracts.Error}`.

| Condition | Code | HTTP |
|---|---|---|
| Malformed JSON, an unknown field, a bad side, format, vendor, regex or context | `invalid_argument` | 400 |
| `path` not found | `not_found` | 404 |
| A path was given but the handler has no file source | `unavailable` | 503 |
| A side is larger than 5 MiB or has more than 100000 lines, or the request body is too large | `resource_limit` | 429 |
| The file source returned a `contracts.Error` | passed through | mapped |

The limits can be changed through `Handler.Limits` (`MaxBytes`, `MaxLines`, `MaxCost`).
