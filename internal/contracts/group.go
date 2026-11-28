package contracts

// DeviceGroup is a named set of devices (§14). Devices reference groups by ID
// in Device.Groups. Groups can target workspaces, broadcast, macros,
// workflows, REST and MCP.
type DeviceGroup struct {
	ID          string            `json:"id"`
	Name        string            `json:"name"` // e.g. "HA-Pair-01"
	Description string            `json:"description,omitempty"`
	Labels      map[string]string `json:"labels,omitempty"`
}
