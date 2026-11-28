# syntax=docker/dockerfile:1.7
#
# Multi-stage, multi-arch images for csd. Build from the repository root:
#
#   docker buildx build -f deploy/container/Dockerfile --target app \
#     --platform linux/arm64,linux/arm/v7,linux/amd64 -t ghcr.io/OWNER/csd-app:TAG .
#
# Targets: broker, app (unprivileged, distroless static, uid 65532), agent (optional privileged
# variant; the native systemd agent is preferred, see deploy/README.md).
# Go cross-compiles on the build platform (no QEMU for the Go build); CGO is disabled.

ARG GO_VERSION=1.27.4
ARG NODE_VERSION=22
ARG DEBIAN_VERSION=trixie

# ---- web frontend (optional: skipped when web/package.json does not exist) ----
FROM --platform=$BUILDPLATFORM node:${NODE_VERSION}-alpine AS web
WORKDIR /w
RUN --mount=type=bind,source=.,target=/ctx \
    mkdir -p /out && \
    if [ -f /ctx/web/package.json ]; then \
      mkdir -p /w/internal/app/webui/dist && cp -a /ctx/web /w/web && \
      cd /w/web && npm ci && npm run build && \
      cp -a /w/internal/app/webui/dist/. /out/; \
    else \
      echo "no web/package.json: building without frontend"; \
    fi

# ---- Go module cache + sources ----
FROM --platform=$BUILDPLATFORM golang:${GO_VERSION}-alpine AS gosrc
WORKDIR /src
ENV CGO_ENABLED=0
COPY go.mod go.sum* ./
# go.mod replaces pin/tftp with this patched local copy; it must exist
# before `go mod download`.
COPY third_party/ third_party/
RUN --mount=type=cache,target=/go/pkg/mod go mod download
COPY . .

FROM gosrc AS build-broker
ARG TARGETOS TARGETARCH TARGETVARIANT VERSION=dev
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    GOOS=$TARGETOS GOARCH=$TARGETARCH GOARM="${TARGETVARIANT#v}" \
    go build -trimpath -ldflags "-s -w -X github.com/perrosenlind/consoleserver/internal/obs.Version=${VERSION}" \
      -o /out/csd-broker ./cmd/csd-broker

FROM gosrc AS build-app
ARG TARGETOS TARGETARCH TARGETVARIANT VERSION=dev
COPY --from=web /out/ internal/app/webui/dist/
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    GOOS=$TARGETOS GOARCH=$TARGETARCH GOARM="${TARGETVARIANT#v}" \
    go build -trimpath -ldflags "-s -w -X github.com/perrosenlind/consoleserver/internal/obs.Version=${VERSION}" \
      -o /out/csd-app ./cmd/csd-app

FROM gosrc AS build-agent
ARG TARGETOS TARGETARCH TARGETVARIANT VERSION=dev
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    for c in csd-agent csdctl; do \
      GOOS=$TARGETOS GOARCH=$TARGETARCH GOARM="${TARGETVARIANT#v}" \
      go build -trimpath -ldflags "-s -w -X github.com/perrosenlind/consoleserver/internal/obs.Version=${VERSION}" \
        -o /out/$c ./cmd/$c || exit 1; \
    done

# ---- runtime: broker ----
FROM gcr.io/distroless/static-debian12:nonroot AS broker
COPY --from=build-broker /out/csd-broker /usr/bin/csd-broker
USER 65532:65532
ENV CSD_CONFIG=/etc/csd/csd.yaml CSD_STATE_DIR=/var/lib/csd GOMEMLIMIT=96MiB
VOLUME ["/var/lib/csd"]
EXPOSE 7444
ENTRYPOINT ["/usr/bin/csd-broker"]
CMD ["--config", "/etc/csd/csd.yaml"]

# ---- runtime: app ----
FROM gcr.io/distroless/static-debian12:nonroot AS app
COPY --from=build-app /out/csd-app /usr/bin/csd-app
USER 65532:65532
ENV CSD_CONFIG=/etc/csd/csd.yaml CSD_STATE_DIR=/var/lib/csd GOMEMLIMIT=170MiB
VOLUME ["/var/lib/csd"]
# Inside the container the app listens on 8443 (no privileged port needed); compose publishes it
# on ${CSD_MGMT_ADDRESS}:443.
EXPOSE 8443
ENTRYPOINT ["/usr/bin/csd-app"]
CMD ["--config", "/etc/csd/csd.yaml"]

# ---- runtime: agent (OPTIONAL privileged variant; prefer the native systemd agent) ----
FROM debian:${DEBIAN_VERSION}-slim AS agent
RUN apt-get update && \
    apt-get install -y --no-install-recommends \
      tcpdump dnsmasq-base hostapd nftables iw iproute2 chrony ca-certificates openssh-client && \
    (apt-get install -y --no-install-recommends uhubctl || true) && \
    rm -rf /var/lib/apt/lists/*
COPY --from=build-agent /out/csd-agent /usr/bin/csd-agent
COPY --from=build-agent /out/csdctl /usr/bin/csdctl
ENV CSD_CONFIG=/etc/csd/csd.yaml CSD_STATE_DIR=/var/lib/csd
EXPOSE 7443
ENTRYPOINT ["/usr/bin/csd-agent"]
CMD ["--config", "/etc/csd/csd.yaml"]
