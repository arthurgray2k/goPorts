package sockets

import (
	"bufio"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// Entry represents a raw socket entry parsed from /proc/net/*
type Entry struct {
	Protocol    string // "TCP" or "UDP"
	LocalIP     net.IP
	LocalPort   int
	RemoteIP    net.IP
	RemotePort  int
	State       string // e.g. "LISTEN"
	UID         uint32
	Inode       uint64
	RawLocalStr string
}

// Scanner scans /proc/net files for listening sockets.
type Scanner struct {
	procRoot string
}

// NewScanner creates a new Scanner targeting procRoot (e.g. "/proc").
func NewScanner(procRoot string) *Scanner {
	if procRoot == "" {
		procRoot = "/proc"
	}
	return &Scanner{procRoot: procRoot}
}

// ScanListeners scans for TCP and UDP listening sockets.
func (s *Scanner) ScanListeners() ([]Entry, error) {
	var results []Entry

	tcpEntries, err := s.scanFile(filepath.Join(s.procRoot, "net", "tcp"), "TCP", false)
	if err == nil {
		results = append(results, tcpEntries...)
	}

	tcp6Entries, err := s.scanFile(filepath.Join(s.procRoot, "net", "tcp6"), "TCP", true)
	if err == nil {
		results = append(results, tcp6Entries...)
	}

	udpEntries, err := s.scanFile(filepath.Join(s.procRoot, "net", "udp"), "UDP", false)
	if err == nil {
		results = append(results, udpEntries...)
	}

	udp6Entries, err := s.scanFile(filepath.Join(s.procRoot, "net", "udp6"), "UDP", true)
	if err == nil {
		results = append(results, udp6Entries...)
	}

	return results, nil
}

func (s *Scanner) scanFile(path string, proto string, isIPv6 bool) ([]Entry, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()

	return ParseProcNetReader(file, proto, isIPv6)
}

// ParseProcNetReader parses /proc/net format from an io.Reader.
func ParseProcNetReader(r io.Reader, proto string, isIPv6 bool) ([]Entry, error) {
	scanner := bufio.NewScanner(r)
	var entries []Entry

	// Skip header line
	if !scanner.Scan() {
		return entries, nil
	}

	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}

		fields := strings.Fields(line)
		if len(fields) < 10 {
			continue
		}

		// fields[1]: local_address (IP:Port)
		// fields[2]: rem_address
		// fields[3]: st (socket state)
		// fields[7]: uid
		// fields[9]: inode

		stateHex := fields[3]
		// TCP_LISTEN is state 0A (10)
		// UDP listening sockets typically have state 07 (UDP_ESTABLISHED in proc net, but listening when rem_address is 00000000:0000)
		if proto == "TCP" && stateHex != "0A" {
			continue
		}

		if proto == "UDP" {
			// For UDP, check that remote port is 0 (unconnected listening socket)
			remParts := strings.Split(fields[2], ":")
			if len(remParts) == 2 && remParts[1] != "0000" {
				continue
			}
		}

		localParts := strings.Split(fields[1], ":")
		if len(localParts) != 2 {
			continue
		}

		ip, err := parseIPHex(localParts[0], isIPv6)
		if err != nil {
			continue
		}

		port, err := strconv.ParseUint(localParts[1], 16, 16)
		if err != nil {
			continue
		}

		uid, _ := strconv.ParseUint(fields[7], 10, 32)
		inode, _ := strconv.ParseUint(fields[9], 10, 64)

		stateStr := "LISTEN"
		if proto == "UDP" {
			stateStr = "UNCONN"
		}

		entries = append(entries, Entry{
			Protocol:    proto,
			LocalIP:     ip,
			LocalPort:   int(port),
			State:       stateStr,
			UID:         uint32(uid),
			Inode:       inode,
			RawLocalStr: fields[1],
		})
	}

	return entries, scanner.Err()
}

func parseIPHex(hexIP string, isIPv6 bool) (net.IP, error) {
	if isIPv6 {
		return parseIPv6Hex(hexIP)
	}
	return parseIPv4Hex(hexIP)
}

func parseIPv4Hex(hexIP string) (net.IP, error) {
	if len(hexIP) != 8 {
		return nil, fmt.Errorf("invalid IPv4 hex length: %d", len(hexIP))
	}
	val, err := strconv.ParseUint(hexIP, 16, 32)
	if err != nil {
		return nil, err
	}
	ip := make(net.IP, 4)
	binary.LittleEndian.PutUint32(ip, uint32(val))
	return ip, nil
}

func parseIPv6Hex(hexIP string) (net.IP, error) {
	if len(hexIP) != 32 {
		return nil, fmt.Errorf("invalid IPv6 hex length: %d", len(hexIP))
	}

	ip := make(net.IP, 16)
	for i := 0; i < 4; i++ {
		wordHex := hexIP[i*8 : (i+1)*8]
		val, err := strconv.ParseUint(wordHex, 16, 32)
		if err != nil {
			return nil, err
		}
		binary.LittleEndian.PutUint32(ip[i*4:(i+1)*4], uint32(val))
	}

	// If IPv4-mapped IPv6 (::ffff:127.0.0.1 or ::ffff:0.0.0.0), return as 4-byte IPv4 for clean presentation
	if ip4 := ip.To4(); ip4 != nil && isIPv4Mapped(ip) {
		return ip4, nil
	}

	return ip, nil
}

func isIPv4Mapped(ip net.IP) bool {
	if len(ip) != 16 {
		return false
	}
	for i := 0; i < 10; i++ {
		if ip[i] != 0 {
			return false
		}
	}
	return ip[10] == 0xff && ip[11] == 0xff
}
