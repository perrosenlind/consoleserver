GO        ?= go
VERSION   ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS   := -s -w -X github.com/perrosenlind/consoleserver/internal/obs.Version=$(VERSION)
CMDS      := csd-agent csd-broker csd-app csd-recovery csdctl
PLATFORMS := linux/arm64 linux/arm/v7 linux/amd64

.PHONY: all build test vet web cross clean
all: vet test build

build:
	@for c in $(CMDS); do CGO_ENABLED=0 $(GO) build -trimpath -ldflags '$(LDFLAGS)' -o bin/$$c ./cmd/$$c || exit 1; done

test:
	$(GO) test -race ./...

vet:
	$(GO) vet ./...

web:
	cd web && npm ci && npm run build

cross:
	@for p in $(PLATFORMS); do \
	  os=$${p%%/*}; rest=$${p#*/}; arch=$${rest%%/*}; arm=$$(echo $$rest | sed -n 's|arm/v||p'); \
	  out=dist/$$os-$$arch$${arm:+v$$arm}; mkdir -p $$out; \
	  for c in $(CMDS); do GOOS=$$os GOARCH=$$arch GOARM=$$arm CGO_ENABLED=0 $(GO) build -trimpath -ldflags '$(LDFLAGS)' -o $$out/$$c ./cmd/$$c || exit 1; done; \
	done

clean:
	rm -rf bin dist
