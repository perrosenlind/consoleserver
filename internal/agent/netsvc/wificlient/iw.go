package wificlient

import (
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// phyInfo is what `iw list` reports for one wiphy.
type phyInfo struct {
	Phy          string
	Modes        []string
	Combinations []string
	Bands        []string
	Concurrent   bool
}

var (
	comboGroupRE = regexp.MustCompile(`#\{\s*([^}]*?)\s*\}\s*<=\s*(\d+)`)
	comboTotalRE = regexp.MustCompile(`total\s*<=\s*(\d+)`)
)

// parseIWList parses `iw list` into per-phy capabilities (bounded to 16
// phys).
func parseIWList(out string) map[string]*phyInfo {
	phys := map[string]*phyInfo{}
	var cur *phyInfo
	section := ""
	var combo strings.Builder
	flush := func() {
		if cur != nil && combo.Len() > 0 {
			c := strings.Join(strings.Fields(combo.String()), " ")
			cur.Combinations = append(cur.Combinations, c)
			if comboConcurrent(c) {
				cur.Concurrent = true
			}
		}
		combo.Reset()
	}
	for _, raw := range strings.Split(out, "\n") {
		line := strings.TrimSpace(raw)
		if strings.HasPrefix(raw, "Wiphy ") {
			flush()
			if len(phys) >= 16 {
				break
			}
			cur = &phyInfo{Phy: strings.TrimSpace(strings.TrimPrefix(raw, "Wiphy "))}
			phys[cur.Phy] = cur
			section = ""
			continue
		}
		if cur == nil {
			continue
		}
		indent := len(raw) - len(strings.TrimLeft(raw, "\t "))
		if indent <= 1 && line != "" && !strings.HasPrefix(line, "*") {
			// A new top-level attribute of the phy.
			flush()
			section = ""
			switch {
			case strings.HasPrefix(line, "Supported interface modes"):
				section = "modes"
			case strings.HasPrefix(line, "valid interface combinations"):
				section = "combos"
			case strings.HasPrefix(line, "Band "):
				b := strings.TrimSuffix(strings.TrimPrefix(line, "Band "), ":")
				name := map[string]string{"1": "2.4GHz", "2": "5GHz", "3": "60GHz", "4": "6GHz"}[b]
				if name != "" && !slices.Contains(cur.Bands, name) {
					cur.Bands = append(cur.Bands, name)
				}
			}
			continue
		}
		switch section {
		case "modes":
			if strings.HasPrefix(line, "* ") {
				cur.Modes = append(cur.Modes, strings.TrimSpace(strings.TrimPrefix(line, "* ")))
			} else if line != "" {
				section = ""
			}
		case "combos":
			switch {
			case strings.HasPrefix(line, "* "):
				flush()
				combo.WriteString(strings.TrimPrefix(line, "* "))
			case strings.HasPrefix(line, "#") || strings.HasPrefix(line, "total"):
				combo.WriteString(" " + line)
			default:
				flush()
				section = ""
			}
		}
	}
	flush()
	return phys
}

// comboConcurrent reports whether one interface combination allows an AP
// and a managed (station) interface at the same time.
func comboConcurrent(c string) bool {
	total := 0
	if m := comboTotalRE.FindStringSubmatch(c); m != nil {
		total, _ = strconv.Atoi(m[1])
	}
	if total < 2 {
		return false
	}
	mgd, ap := -1, -1
	limits := map[int]int{}
	for i, g := range comboGroupRE.FindAllStringSubmatch(c, -1) {
		n, _ := strconv.Atoi(g[2])
		limits[i] = n
		for _, t := range strings.Split(g[1], ",") {
			switch strings.TrimSpace(t) {
			case "managed":
				mgd = i
			case "AP":
				ap = i
			}
		}
	}
	if mgd < 0 || ap < 0 {
		return false
	}
	return mgd != ap || limits[mgd] >= 2
}

// iwDevEntry is one netdev from `iw dev`.
type iwDevEntry struct{ Phy, Interface, MAC, Type string }

// parseIWDev parses `iw dev` (phy#N headers, Interface blocks).
func parseIWDev(out string) []iwDevEntry {
	var res []iwDevEntry
	phy := ""
	var cur *iwDevEntry
	for _, raw := range strings.Split(out, "\n") {
		line := strings.TrimSpace(raw)
		switch {
		case strings.HasPrefix(line, "phy#"):
			phy = "phy" + strings.TrimPrefix(line, "phy#")
			cur = nil
		case strings.HasPrefix(line, "Interface "):
			if len(res) >= 32 {
				return res
			}
			res = append(res, iwDevEntry{Phy: phy, Interface: strings.TrimPrefix(line, "Interface ")})
			cur = &res[len(res)-1]
		case strings.HasPrefix(line, "Unnamed"):
			cur = nil
		case cur != nil && strings.HasPrefix(line, "addr "):
			cur.MAC = strings.TrimPrefix(line, "addr ")
		case cur != nil && strings.HasPrefix(line, "type "):
			cur.Type = strings.TrimPrefix(line, "type ")
		}
	}
	return res
}
