package analyzer

import (
	"net"
	"strconv"
	"strings"

	"github.com/arthurgray2k/goPorts/internal/process"
	"github.com/arthurgray2k/goPorts/internal/sockets"
)

type ExposureType string

const (
	ExposureLocal    ExposureType = "LOCAL ONLY"
	ExposureAll      ExposureType = "ALL INTERFACES"
	ExposureSpecific ExposureType = "SPECIFIC INTERFACE"
)

// Listener represents a fully analyzed network listener socket.
type Listener struct {
	Port         int          `json:"port"`
	Protocol     string       `json:"protocol"` // "TCP" or "UDP"
	BindAddress  string       `json:"address"`  // "127.0.0.1", "0.0.0.0", "::", etc.
	ProcessName  string       `json:"process"`  // "sshd", "node", "unavailable"
	PID          int          `json:"pid"`      // e.g. 812, 0 if unavailable
	User         string       `json:"user"`     // "mint", "root", "unknown"
	State        string       `json:"state"`    // "LISTEN" or "UNCONN"
	Inode        uint64       `json:"inode"`
	Exposure     ExposureType `json:"exposure"`      // "LOCAL ONLY", "ALL INTERFACES", "SPECIFIC INTERFACE"
	ExposureDesc string       `json:"exposure_desc"` // "Localhost only", "Listening on all interfaces", etc.
	ErrorReason  string       `json:"error_reason,omitempty"`
}

// FilterOptions contains criteria for filtering listeners.
type FilterOptions struct {
	Port         int
	ProcessName  string
	TCPOnly      bool
	UDPOnly      bool
	LocalOnly    bool
	ExternalOnly bool
}

// ClassifyExposure determines exposure for a given bind IP.
func ClassifyExposure(ip net.IP) (ExposureType, string) {
	if ip == nil {
		return ExposureAll, "Listening on all interfaces"
	}

	if ip.IsLoopback() {
		return ExposureLocal, "Localhost only"
	}

	if ip.IsUnspecified() {
		return ExposureAll, "Listening on all interfaces"
	}

	return ExposureSpecific, "Bound to specific interface"
}

// AnalyzeListeners converts raw socket entries and process maps into analyzed Listeners.
func AnalyzeListeners(entries []sockets.Entry, procMap map[uint64]process.ProcessInfo, mapper *process.Mapper) []Listener {
	var listeners []Listener

	for _, entry := range entries {
		expType, expDesc := ClassifyExposure(entry.LocalIP)

		procName := "unavailable"
		pid := 0
		var errReason string

		if info, found := procMap[entry.Inode]; found {
			procName = info.Name
			pid = info.PID
		} else {
			errReason = "permission denied"
		}

		userName := "unknown"
		if mapper != nil {
			userName = mapper.ResolveUser(entry.UID)
		}

		ipStr := entry.LocalIP.String()
		if ipStr == "<nil>" {
			ipStr = "0.0.0.0"
		}

		listeners = append(listeners, Listener{
			Port:         entry.LocalPort,
			Protocol:     entry.Protocol,
			BindAddress:  ipStr,
			ProcessName:  procName,
			PID:          pid,
			User:         userName,
			State:        entry.State,
			Inode:        entry.Inode,
			Exposure:     expType,
			ExposureDesc: expDesc,
			ErrorReason:  errReason,
		})
	}

	return listeners
}

// FilterListeners applies the filter options to a slice of listeners.
func FilterListeners(listeners []Listener, opts FilterOptions) []Listener {
	var filtered []Listener

	for _, l := range listeners {
		// Filter by Protocol
		if opts.TCPOnly && l.Protocol != "TCP" {
			continue
		}
		if opts.UDPOnly && l.Protocol != "UDP" {
			continue
		}

		// Filter by Port
		if opts.Port > 0 && l.Port != opts.Port {
			continue
		}

		// Filter by Process Name (case-insensitive search or PID match if string is numeric)
		if opts.ProcessName != "" {
			query := strings.ToLower(opts.ProcessName)
			procMatch := strings.Contains(strings.ToLower(l.ProcessName), query)
			pidMatch := false
			if pidVal, err := strconv.Atoi(opts.ProcessName); err == nil && pidVal == l.PID {
				pidMatch = true
			}
			if !procMatch && !pidMatch {
				continue
			}
		}

		// Filter by Exposure
		if opts.LocalOnly && l.Exposure != ExposureLocal {
			continue
		}
		if opts.ExternalOnly && l.Exposure == ExposureLocal {
			continue
		}

		filtered = append(filtered, l)
	}

	return filtered
}
