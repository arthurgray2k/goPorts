package output

import (
	"encoding/json"
	"fmt"
	"io"
	"os"

	"github.com/arthurgray2k/goPorts/internal/analyzer"
)

// PrintJSON outputs the listeners as formatted JSON.
func PrintJSON(w io.Writer, listeners []analyzer.Listener) error {
	if listeners == nil {
		listeners = []analyzer.Listener{}
	}
	encoder := json.NewEncoder(w)
	encoder.SetIndent("", "  ")
	return encoder.Encode(listeners)
}

// PrintText outputs the human-readable tabular and exposure analysis output.
func PrintText(w io.Writer, listeners []analyzer.Listener) {
	if len(listeners) == 0 {
		fmt.Fprintln(w, "No matching network listeners found.")
		return
	}

	useColor := shouldColorize()

	green := "\033[32m"
	yellow := "\033[33m"
	reset := "\033[0m"

	if !useColor {
		green = ""
		yellow = ""
		reset = ""
	}

	fmt.Fprintln(w, "NETWORK LISTENERS")
	fmt.Fprintln(w, "────────────────────────────────────────────────────────")
	fmt.Fprintf(w, "%-7s %-7s %-18s %-16s %-8s\n", "PORT", "PROTO", "BIND ADDRESS", "PROCESS", "PID")

	for _, l := range listeners {
		bindStr := fmt.Sprintf("%s:*", l.BindAddress)
		pidStr := fmt.Sprintf("%d", l.PID)
		if l.PID == 0 {
			pidStr = "-"
		}
		procStr := l.ProcessName
		if l.ErrorReason != "" && l.ProcessName == "unavailable" {
			procStr = "unavailable"
		}

		fmt.Fprintf(w, "%-7d %-7s %-18s %-16s %-8s\n", l.Port, l.Protocol, bindStr, procStr, pidStr)
	}

	fmt.Fprintln(w)
	fmt.Fprintln(w, "EXPOSURE")
	fmt.Fprintln(w, "───────────────────────────────────────────────")

	for _, l := range listeners {
		sym := "✓"
		color := green
		if l.Exposure != analyzer.ExposureLocal {
			sym = "⚠"
			color = yellow
		}

		procStr := l.ProcessName
		if l.PID > 0 {
			fmt.Fprintf(w, "\n%s%s%s %-5d %s\n", color, sym, reset, l.Port, procStr)
		} else {
			fmt.Fprintf(w, "\n%s%s%s %-5d %s\n", color, sym, reset, l.Port, procStr)
		}

		desc := l.ExposureDesc
		if l.ErrorReason != "" {
			desc += fmt.Sprintf(" (%s)", l.ErrorReason)
		}
		fmt.Fprintf(w, "     %s\n", desc)
	}
}

func shouldColorize() bool {
	if os.Getenv("NO_COLOR") != "" {
		return false
	}
	fi, err := os.Stdout.Stat()
	if err != nil {
		return false
	}
	return (fi.Mode() & os.ModeCharDevice) != 0
}
