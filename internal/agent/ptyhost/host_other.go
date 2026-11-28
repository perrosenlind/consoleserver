//go:build !linux && !darwin

package ptyhost

import (
	"errors"
	"log/slog"

	"github.com/perrosenlind/consoleserver/internal/agent/portmgr"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// Host is unsupported on this platform.
type Host struct{ mgr *portmgr.Manager }

func New(cfg Config, mgr *portmgr.Manager, log *slog.Logger) *Host { return &Host{mgr: mgr} }

func (h *Host) Open(contracts.PTYOpenRequest) (contracts.PortInfo, error) {
	return contracts.PortInfo{}, errors.New("ptyhost: unsupported platform")
}

func (h *Host) Close(key string) error { return h.mgr.Close(key) }

func (h *Host) Count() int { return 0 }
