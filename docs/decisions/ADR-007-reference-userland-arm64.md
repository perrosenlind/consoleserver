# ADR-007: Reference userland is arm64; linux/arm/v7 remains a supported build

| Field | Value |
|---|---|
| Status | proposed |
| Date | 2026-11-28 |
| Requirements | §1, §89 |
| Related | Technology choices in [`01-architecture.md`](../01-architecture.md) §1, `CLAUDE.md` target constraints |
| Affects | build (`make cross`), installer, container images, [`14-deployment.md`](../14-deployment.md), [`15-pi3-constraints.md`](../15-pi3-constraints.md), [`08-plugin-abi.md`](../08-plugin-abi.md) |

## Context

§1: "Initial reference platform: Raspberry Pi 3, Raspberry Pi OS / Debian, **ARM32 initially**."
`CLAUDE.md`: the reference device runs "Debian 13 **arm64** userland", and builds are also required for
`linux/arm/v7` and `linux/amd64`. These disagree about which architecture is the *reference*. That choice
drives test coverage, the budgets in doc 15, and which container images ship first.

Facts:
- The Pi 3 SoC (BCM2837, Cortex-A53) is ARMv8 and runs either a 32-bit (armhf) or a 64-bit (arm64) userland.
- Go arm64 binaries are about 5–10 % larger and use somewhat more RSS (8-byte pointers). They run faster: there are more registers and the 64-bit code
  generation is better. The Pi 3's BCM2837 does **not** implement the ARMv8 Crypto Extensions, so AES is
  software-only on both arches, and ChaCha20-Poly1305 is the preferred TLS cipher (doc 15 §1).
- Debian 13 and Raspberry Pi OS ship both `armhf` and `arm64`.
- `modernc.org/sqlite` and `wazero` support both. wazero has a **compiler** backend only on arm64 and amd64.
  On arm/v7 it falls back to its **interpreter**, which is 5–20× slower for plugin code.

## Options

| # | Option | Pros | Cons |
|---|---|---|---|
| A | armhf (arm/v7) is the reference | Literal reading of §1; smallest RSS | Plugins are interpreted (slow); the developer's reference Pi runs arm64; both targets need testing anyway |
| B | arm64 is the reference; arm/v7 is a supported, CI-built, smoke-tested target | Matches the physical reference device; wazero compiler; faster codegen | Departs from the literal §1 wording |

## Decision (proposed)

Option B.
- The **reference** platform for budgets, soak tests and acceptance is a Raspberry Pi 3 running a Debian 13
  **arm64** userland.
- `linux/arm/v7` is a first-class *build and release* target. Every release builds it, runs the unit tests
  under qemu-user in CI, and smoke-tests it.
- Doc 15 adds an arm/v7 column wherever the budgets differ. In wazero interpreter mode the same plugin
  wall-time limits apply, so heavy plugins may time out (doc 08 §8).
- §1 "ARM32 initially" is read as "ARM32 must work from the start", not as "ARM32 only".

## Consequences

- Plugin CPU limits are expressed as wall time plus concurrency caps (wazero has no fuel metering), so on arm/v7 the interpreter hits the wall-time
  limit sooner. The plugin manager then reports `resource_limit` with the reason; it never hangs.
- Release artifacts are `csd_<ver>_linux_arm64`, `csd_<ver>_linux_armv7` and `csd_<ver>_linux_amd64`.
  Multi-arch container manifests contain all three.

## Verification

CI builds all three. Integration-tagged tests run on the reference Pi (arm64) before each release. An
arm/v7 smoke test runs under qemu: start the stack, open a pty session, run one plugin.
