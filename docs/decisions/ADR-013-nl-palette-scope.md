# ADR-013: Natural-language command palette is a deterministic grammar + entity resolver

| Field | Value |
|---|---|
| Status | proposed |
| Date | 2026-11-28 |
| Requirements | §4, §26, §27, §28 |
| Related | — |
| Affects | `internal/app/palette`, web frontend, [`06`](../06-rest-api.md) `/palette`, [`03`](../03-component-boundaries.md) |

## Context

§27 asks for "lightweight **offline** natural-language interpretation (e.g. `open both FortiGates in grid
and start logging`) translated into existing deterministic actions". It rules out cloud AI and asks for "a
simple parser/intent engine" on the Pi 3. §26 forbids AI analysis. The requirements leave three things
open: how broad the language is, whether ambiguity is resolved automatically, and where the parsing runs.

## Decision (proposed)

**Engine.** A deterministic, rule-based parser in `csd-app`, served at `POST /api/v1/palette/interpret`.
No ML and no network. The pipeline:
1. Normalize the input (lowercase, strip punctuation).
2. Tokenize it.
3. Split it into clauses on conjunctions (`and`, `then`, `,`).
4. Match each clause against an **intent grammar**: verb synonyms × object types × modifiers.
5. Resolve entity mentions against live names: devices, adapters, groups, workspaces, macros, workflows
   and interfaces.
   - Ranking is exact match, then prefix, then token-set match.
   - Plurals and quantifiers are handled (`both`, `all`, `every`, numbers).
   - Vendor and group nouns resolve too: `FortiGates` means devices whose vendor is Fortinet, or the
     group `FortiGate`.

**Output.** An ordered list of **proposed actions** (`{action, params, confidence, explanation}`). Each one
maps 1:1 to an existing REST operation.
- The UI shows the plan, and **nothing executes until the user presses Enter on it**.
- If two candidates score equally, the palette asks the user to choose. It never guesses.
- Any action that would hit a risk rule goes through the normal risk pipeline.

**Scope in v1.** Intents:
- open terminal(s) in tabs, grid or split;
- switch workspace;
- run a macro; run a workflow;
- start/stop logging; start/stop PCAP;
- create a bookmark; open a file; open a network tool;
- toggle broadcast; set the TX mode.

Unknown phrases fall back to a fuzzy command search over the palette's action list.

**Language and extensibility.** English only in v1. The grammar tables are data (YAML), so data-only
plugins can add other languages or vendor terms.

**Budget.** Under 5 ms per interpretation on a Pi 3, and under 2 MiB RSS for the grammar tables.

## Consequences

- The palette is deterministic and testable with golden files (`input → plan`). There is no hidden model state.
- The palette is not exposed as an MCP tool, because MCP clients already have structured tools.

## Verification

- Golden-file tests over at least 100 phrases.
- A fuzz test asserting that the interpreter never panics and never returns an action outside the registry.
