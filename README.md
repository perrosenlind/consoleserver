# consoleserver

A modern, self-hosted, **offline-first console server** and network-engineering toolbox. It combines serial console server, web terminal, SSH/Telnet/local shell, Serial-over-IP (raw TCP / RFC 2217), session recording and replay, network services (DHCP/DNS/NAT/NTP/Syslog/Wi-Fi AP), packet capture, file transfer, config management, a deterministic workflow engine, a REST API and an MCP server.

Reference hardware is a **Raspberry Pi 3**. The design also targets Pi 4/5, Debian/Ubuntu on arm64/armv7/x86-64, VMs, Docker and Podman.

> Status: under active development (v1). See [milestones](docs/01-architecture.md#10-milestones).

## Documentation

- [Requirements](docs/00-requirements.md)
- [Architecture & decisions](docs/01-architecture.md)
- Further design docs live in [`docs/`](docs/)

## Layout

```
cmd/         csd-agent (privileged host agent), csd-broker (session broker),
             csd-app (API/Web/MCP/workflows/...), csd-recovery, csdctl
internal/    contracts, shared libs and service implementations
web/         TypeScript/Preact + xterm.js frontend (embedded into csd-app)
vendor-profiles/  data-driven vendor definitions
plugins/     WASM plugin SDK and examples
deploy/      systemd units and Docker/Podman compose files
installer/   native installer for Raspberry Pi OS / Debian / Ubuntu
```

## Build

```sh
make            # vet, test, build for host
make cross      # linux/arm64, linux/arm/v7, linux/amd64 into dist/
```

## Security note

v1 has **no user authentication** by design. Web, REST and MCP must be bound only to trusted management interfaces. Internal components authenticate to each other with mutual TLS.

## License

MIT
