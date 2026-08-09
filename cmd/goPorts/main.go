package main

import (
	"flag"
	"fmt"
	"os"
	"sort"
	"strconv"

	"github.com/arthurgray2k/goPorts/internal/analyzer"
	"github.com/arthurgray2k/goPorts/internal/output"
	"github.com/arthurgray2k/goPorts/internal/process"
	"github.com/arthurgray2k/goPorts/internal/sockets"
)

func main() {
	var (
		tcpFlag      bool
		udpFlag      bool
		localFlag    bool
		externalFlag bool
		jsonFlag     bool
		helpFlag     bool
	)

	flag.BoolVar(&tcpFlag, "tcp", false, "Show TCP listeners only")
	flag.BoolVar(&udpFlag, "udp", false, "Show UDP listeners only")
	flag.BoolVar(&localFlag, "local", false, "Show localhost-only listeners")
	flag.BoolVar(&externalFlag, "external", false, "Show non-loopback listeners")
	flag.BoolVar(&jsonFlag, "json", false, "Output results in JSON format")
	flag.BoolVar(&helpFlag, "help", false, "Show help message")

	flag.Usage = func() {
		fmt.Fprintf(os.Stderr, "goPorts - Linux network listener & exposure inspector\n\n")
		fmt.Fprintf(os.Stderr, "Usage:\n")
		fmt.Fprintf(os.Stderr, "  goPorts [flags] [port|process]\n\n")
		fmt.Fprintf(os.Stderr, "Flags:\n")
		flag.PrintDefaults()
		fmt.Fprintf(os.Stderr, "\nExamples:\n")
		fmt.Fprintf(os.Stderr, "  goPorts\n")
		fmt.Fprintf(os.Stderr, "  goPorts 3000\n")
		fmt.Fprintf(os.Stderr, "  goPorts sshd\n")
		fmt.Fprintf(os.Stderr, "  goPorts --external --json\n")
	}

	flag.Parse()

	if helpFlag {
		flag.Usage()
		os.Exit(0)
	}

	opts := analyzer.FilterOptions{
		TCPOnly:      tcpFlag,
		UDPOnly:      udpFlag,
		LocalOnly:    localFlag,
		ExternalOnly: externalFlag,
	}

	args := flag.Args()
	if len(args) > 0 {
		arg := args[0]
		if port, err := strconv.Atoi(arg); err == nil && port > 0 && port <= 65535 {
			opts.Port = port
		} else {
			opts.ProcessName = arg
		}
	}

	scanner := sockets.NewScanner("/proc")
	entries, err := scanner.ScanListeners()
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error scanning listeners: %v\n", err)
		os.Exit(1)
	}

	mapper := process.NewMapper("/proc")
	procMap, _ := mapper.MapSocketsToProcesses()

	listeners := analyzer.AnalyzeListeners(entries, procMap, mapper)
	filtered := analyzer.FilterListeners(listeners, opts)

	// Sort listeners by Port, then Protocol
	sort.Slice(filtered, func(i, j int) bool {
		if filtered[i].Port == filtered[j].Port {
			return filtered[i].Protocol < filtered[j].Protocol
		}
		return filtered[i].Port < filtered[j].Port
	})

	if jsonFlag {
		if err := output.PrintJSON(os.Stdout, filtered); err != nil {
			fmt.Fprintf(os.Stderr, "Error printing JSON: %v\n", err)
			os.Exit(1)
		}
	} else {
		output.PrintText(os.Stdout, filtered)
	}
}
