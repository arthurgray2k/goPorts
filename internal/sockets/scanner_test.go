package sockets

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func TestParseIPv4Hex(t *testing.T) {
	// 0100007F -> 127.0.0.1
	ip, err := parseIPv4Hex("0100007F")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if ip.String() != "127.0.0.1" {
		t.Errorf("expected 127.0.0.1, got %s", ip.String())
	}

	// 00000000 -> 0.0.0.0
	ip, err = parseIPv4Hex("00000000")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if ip.String() != "0.0.0.0" {
		t.Errorf("expected 0.0.0.0, got %s", ip.String())
	}

	_, err = parseIPv4Hex("invalid")
	if err == nil {
		t.Errorf("expected error for invalid hex length")
	}

	_, err = parseIPv4Hex("ZZZZZZZZ")
	if err == nil {
		t.Errorf("expected error for invalid hex characters")
	}
}

func TestParseIPv6Hex(t *testing.T) {
	// 00000000000000000000000001000000 -> ::1
	ip, err := parseIPv6Hex("00000000000000000000000001000000")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if ip.String() != "::1" {
		t.Errorf("expected ::1, got %s", ip.String())
	}

	// 00000000000000000000000000000000 -> ::
	ip, err = parseIPv6Hex("00000000000000000000000000000000")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if ip.String() != "::" {
		t.Errorf("expected ::, got %s", ip.String())
	}

	// IPv4-mapped IPv6: 0000000000000000FFFF00000100007F -> 127.0.0.1
	ip, err = parseIPv6Hex("0000000000000000FFFF00000100007F")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if ip.String() != "127.0.0.1" {
		t.Errorf("expected 127.0.0.1 for mapped IPv6, got %s", ip.String())
	}

	_, err = parseIPv6Hex("short")
	if err == nil {
		t.Errorf("expected error for invalid length")
	}

	_, err = parseIPv6Hex("ZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZ")
	if err == nil {
		t.Errorf("expected error for invalid hex chars")
	}
}

func TestParseProcNetTCP(t *testing.T) {
	content := `  sl  local_address rem_address st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 0100007F:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 42819 1 0000000000000000 100 0 0 10 0
   1: 00000000:0B77 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 104231 1 0000000000000000 100 0 0 10 0
   2: 0100007F:0016 0100007F:C102 01 00000000:00000000 00:00000000 00000000  1000        0 104299 1 0000000000000000 100 0 0 10 0
`
	entries, err := ParseProcNetReader(bytes.NewBufferString(content), "TCP", false)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if len(entries) != 2 {
		t.Fatalf("expected 2 listening entries, got %d", len(entries))
	}

	if entries[0].LocalPort != 22 || entries[0].LocalIP.String() != "127.0.0.1" || entries[0].Inode != 42819 {
		t.Errorf("entry 0 mismatch: %+v", entries[0])
	}

	if entries[1].LocalPort != 2935 || entries[1].LocalIP.String() != "0.0.0.0" || entries[1].Inode != 104231 {
		t.Errorf("entry 1 mismatch: %+v", entries[1])
	}
}

func TestParseProcNetUDP(t *testing.T) {
	content := `  sl  local_address rem_address st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000:14E9 00000000:0000 07 00000000:00000000 00:00000000 00000000   105        0 24810 1 0000000000000000 100 0 0 10 0
`
	entries, err := ParseProcNetReader(bytes.NewBufferString(content), "UDP", false)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if len(entries) != 1 {
		t.Fatalf("expected 1 entry, got %d", len(entries))
	}

	if entries[0].LocalPort != 5353 || entries[0].LocalIP.String() != "0.0.0.0" || entries[0].Inode != 24810 {
		t.Errorf("entry 0 mismatch: %+v", entries[0])
	}
}

func TestScanListenersWithMockProc(t *testing.T) {
	tempProc := t.TempDir()
	netDir := filepath.Join(tempProc, "net")
	if err := os.MkdirAll(netDir, 0755); err != nil {
		t.Fatalf("failed to create net dir: %v", err)
	}

	tcpContent := `  sl  local_address rem_address st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 0100007F:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 42819 1 0000000000000000 100 0 0 10 0
`
	if err := os.WriteFile(filepath.Join(netDir, "tcp"), []byte(tcpContent), 0644); err != nil {
		t.Fatalf("failed to write mock tcp file: %v", err)
	}

	scanner := NewScanner(tempProc)
	entries, err := scanner.ScanListeners()
	if err != nil {
		t.Fatalf("unexpected error scanning listeners: %v", err)
	}

	if len(entries) != 1 || entries[0].LocalPort != 22 {
		t.Errorf("unexpected scan result: %+v", entries)
	}
}
