package output

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/arthurgray2k/goPorts/internal/analyzer"
)

func TestPrintJSON(t *testing.T) {
	listeners := []analyzer.Listener{
		{
			Port:         22,
			Protocol:     "TCP",
			BindAddress:  "0.0.0.0",
			ProcessName:  "sshd",
			PID:          812,
			User:         "root",
			State:        "LISTEN",
			Exposure:     analyzer.ExposureAll,
			ExposureDesc: "Listening on all interfaces",
		},
	}

	var buf bytes.Buffer
	err := PrintJSON(&buf, listeners)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	var unmarshaled []analyzer.Listener
	err = json.Unmarshal(buf.Bytes(), &unmarshaled)
	if err != nil {
		t.Fatalf("failed to unmarshal generated JSON: %v", err)
	}

	if len(unmarshaled) != 1 || unmarshaled[0].Port != 22 || unmarshaled[0].ProcessName != "sshd" {
		t.Errorf("unmarshaled json mismatch: %+v", unmarshaled)
	}

	// Test nil listeners
	buf.Reset()
	err = PrintJSON(&buf, nil)
	if err != nil {
		t.Fatalf("unexpected error for nil listeners: %v", err)
	}
	if strings.TrimSpace(buf.String()) != "[]" {
		t.Errorf("expected empty JSON array [], got %s", buf.String())
	}
}

func TestPrintText(t *testing.T) {
	listeners := []analyzer.Listener{
		{
			Port:         22,
			Protocol:     "TCP",
			BindAddress:  "0.0.0.0",
			ProcessName:  "sshd",
			PID:          812,
			Exposure:     analyzer.ExposureAll,
			ExposureDesc: "Listening on all interfaces",
		},
		{
			Port:         3000,
			Protocol:     "TCP",
			BindAddress:  "127.0.0.1",
			ProcessName:  "node",
			PID:          18342,
			Exposure:     analyzer.ExposureLocal,
			ExposureDesc: "Localhost only",
		},
		{
			Port:         53,
			Protocol:     "UDP",
			BindAddress:  "127.0.0.53",
			ProcessName:  "unavailable",
			PID:          0,
			Exposure:     analyzer.ExposureLocal,
			ExposureDesc: "Localhost only",
			ErrorReason:  "permission denied",
		},
	}

	t.Setenv("NO_COLOR", "1")

	var buf bytes.Buffer
	PrintText(&buf, listeners)
	out := buf.String()

	if !strings.Contains(out, "NETWORK LISTENERS") {
		t.Errorf("expected header NETWORK LISTENERS in output")
	}
	if !strings.Contains(out, "22      TCP     0.0.0.0:*          sshd             812") {
		t.Errorf("expected table row for sshd, got:\n%s", out)
	}
	if !strings.Contains(out, "EXPOSURE") {
		t.Errorf("expected EXPOSURE header in output")
	}
	if !strings.Contains(out, "⚠ 22    sshd") {
		t.Errorf("expected warning symbol for port 22 in output, got:\n%s", out)
	}
	if !strings.Contains(out, "✓ 3000  node") {
		t.Errorf("expected checkmark symbol for port 3000 in output, got:\n%s", out)
	}
	if !strings.Contains(out, "Localhost only (permission denied)") {
		t.Errorf("expected permission denied text in output, got:\n%s", out)
	}
}

func TestPrintTextEmpty(t *testing.T) {
	var buf bytes.Buffer
	PrintText(&buf, []analyzer.Listener{})
	if !strings.Contains(buf.String(), "No matching network listeners found.") {
		t.Errorf("expected empty message, got %s", buf.String())
	}
}
