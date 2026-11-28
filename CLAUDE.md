# Working conventions for this repository

Read first: `docs/00-requirements.md` (product requirements, §-numbered), `docs/01-architecture.md`
(decisions/ADRs), `docs/02-interfaces.md` (shared wire/config/path contracts), `internal/contracts/`.

## Hard rules
- **Public repo.** Never commit real IPs, hostnames, usernames, MAC addresses, adapter serial numbers or
  other details of the developer's machines. Use RFC 5737 / RFC 1918 example addresses
  (`192.0.2.x`, `198.51.100.x`) and fake serials (`FT000001`) in fixtures and docs.
- Go: one module, `CGO_ENABLED=0` only (pure-Go deps; SQLite = `modernc.org/sqlite`). Go 1.27.
- `internal/contracts` is the shared contract. Add to it if needed; do not change existing JSON names
  without updating `docs/02-interfaces.md` and noting it in your final report.
- Stay inside the directories your task owns. If you need a change elsewhere, make the smallest
  change possible and call it out in your report.
- Every bounded resource is explicit: no unbounded channels/slices/maps fed by external input.
  Producers on the serial path must never block on consumers.
- Structured logging via `log/slog` (`internal/obs`). Graceful shutdown on SIGTERM via context.
- **Test everything:** every exported function/method and every non-trivial unexported one has unit
  tests (happy, error and edge paths; table-driven where sensible); ≥80% statement coverage per
  package (`go test -cover`); frontend logic covered by vitest with the same bar.
- Tests: `go test -race ./...` must pass. Use pty pairs (`github.com/creack/pty`) or `net.Pipe` instead
  of real serial hardware. Never require root, real USB devices or network changes in unit tests;
  gate hardware/root integration tests behind build tag `integration`.
- Never write to, or send BREAK on, real serial devices from tests or scripts.
- Network-changing code (nftables, dnsmasq, interface config) must be testable via a command-runner
  interface with a fake; real execution only in the host agent.
- Frontend: TypeScript strict, Preact, Vite, xterm.js. Build output goes to `internal/app/webui/dist`
  and is embedded with `go:embed`. Desktop-first.
- Commit to your branch with clear messages ending with the trailer
  `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`.

## Target constraints
Reference device: Raspberry Pi 3 (905 MB RAM, 4× Cortex-A53), Debian 13 arm64 userland. Also build
for linux/arm/v7 and linux/amd64 (`make cross`). Idle RSS budget for all csd processes ≤ 150 MB.

## Commands
- `make` — vet, test, build; `make cross` — cross-compile; `make web` — build frontend.
