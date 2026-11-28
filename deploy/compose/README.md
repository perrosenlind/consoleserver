# Container deployment (Docker / Podman)

`csd-broker` and `csd-app` run as unprivileged containers. Each image is distroless/static,
uses a read-only rootfs, drops all capabilities and sets `no-new-privileges`. The **host agent
runs natively** (preferred): install it with the native installer and leave broker/app to
the containers. An optional privileged agent container exists for hosts where that is not possible.

```
host ── csd-agent (systemd, root)  listens 172.29.250.1:7443 (hostlink gateway, mTLS)
          │
   hostlink bridge 172.29.250.0/24 ──┬── broker ──┐
                                     └── app ─────┤ backend (internal: true)
                                          │
                     published ONLY on ${CSD_MGMT_ADDRESS}:443 → app:8443
```

* `backend` is `internal: true`: it has no egress and cannot publish ports. app ↔ broker traffic
  stays there (mTLS anyway; a private network is not trusted by itself, §2).
* `hostlink` is a plain bridge used to reach the host agent at the gateway address. Internal ports
  (7443/7444) are never published on the host.
* Only `app` publishes a port. `CSD_MGMT_ADDRESS` is **required** (`${VAR:?}`), so compose fails
  instead of silently binding every interface.

## Prerequisites

1. Native install of the agent (creates users, PKI, state dirs):
   `sudo installer/install.sh --from dist/linux-arm64 --mgmt-address 192.0.2.10:443`, then
   `sudo systemctl disable --now csd-broker csd-app` (the containers replace them).
2. Config for the container profile: start from [`csd.container.yaml`](csd.container.yaml)
   (`broker_url: https://broker:7444`, `agent_url: https://172.29.250.1:7443`, app listener
   `0.0.0.0:8443` *inside* its container). Set `agent.listen` to the hostlink gateway; the agent must
   tolerate that address not existing yet at boot (it appears when the network is created).
3. Certificates: the broker certificate must also carry the DNS SAN `broker` (the app dials
   `https://broker:7444`). If the agent's certificate is verified by IP, it must carry
   `172.29.250.1`.
4. Ownership: broker/app run as `${CSD_UID}:${CSD_GID}`. Set them to the host `csd` user so
   the bind-mounted `/var/lib/csd` keeps the native ownership:
   `export CSD_UID=$(id -u csd) CSD_GID=$(id -g csd)`.

## Docker

```sh
export CSD_MGMT_ADDRESS=192.0.2.10 CSD_UID=$(id -u csd) CSD_GID=$(id -g csd) CSD_VERSION=v1.0.0
docker compose -f deploy/compose/compose.yaml up -d
docker compose -f deploy/compose/compose.yaml ps          # health status
# optional privileged agent container instead of the native one:
docker compose -f deploy/compose/compose.yaml --profile host-agent up -d
```

Variables: `CSD_MGMT_ADDRESS` (required), `CSD_MGMT_PORT` (443), `CSD_VERSION` (latest),
`CSD_IMAGE_PREFIX`, `CSD_CONFIG_DIR` (/etc/csd), `CSD_STATE_DIR` (/var/lib/csd),
`CSD_UID`/`CSD_GID` (65532), `CSD_HOSTLINK_SUBNET`/`CSD_HOSTLINK_GATEWAY`.

Build images locally (multi-arch via buildx):

```sh
docker buildx build -f deploy/container/Dockerfile --target app \
  --platform linux/arm64,linux/arm/v7,linux/amd64 -t csd-app:dev .
```

Restart policies: broker and app use `unless-stopped`; the agent container uses `always`.
`depends_on` only orders startup. A broker restart does not restart the app, and the reverse holds too.

## Podman

**Rootful Podman is recommended.** With rootless Podman, the bridge gateway lives in the rootless
network namespace, not on the host, so `172.29.250.1` does not reach the host agent. There you
must point `agent_url` at `host.containers.internal` and have the agent listen on a host address.
That widens the agent's exposure (it is still mTLS-only), so rootful is the simpler choice.

### podman-compose

```sh
sudo CSD_MGMT_ADDRESS=192.0.2.10 CSD_UID=$(id -u csd) CSD_GID=$(id -g csd) \
  podman-compose -f deploy/compose/compose.yaml up -d
```

The same `compose.yaml` works: `internal:` networks, `mem_limit`, healthchecks and the `:?`
variable check are supported. Podman runs compose healthchecks only when a systemd timer is
available (`podman healthcheck run` otherwise).

### Quadlet (systemd-native Podman)

Files in [`../quadlet/`](../quadlet/): `csd-backend.network`, `csd-hostlink.network`,
`csd-broker.container`, `csd-app.container`.

```sh
sudo cp deploy/quadlet/* /etc/containers/systemd/
sudoedit /etc/containers/systemd/csd-app.container     # PublishPort=<mgmt-ip>:443:8443, User/Group
sudoedit /etc/containers/systemd/csd-broker.container  # User/Group = id -u/-g csd
sudo systemctl daemon-reload
sudo systemctl start csd-broker csd-app
```

Quadlet does not expand variables in `PublishPort=`, so write the management IP literally.
A `PublishPort` without an address would bind all interfaces. The units have
`Wants=csd-agent.service` so the native agent starts first, `Restart=always`, and
`HealthOnFailure=kill` (systemd then restarts the container).

## Health checks

Container health checks run `<binary> --config /etc/csd/csd.yaml --healthcheck`. The binary
queries its own local health endpoint and exits 0/1 (distroless images have no curl). This flag
is part of the binary contract, see `deploy/README.md`.
