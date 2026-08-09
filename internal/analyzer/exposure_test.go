package analyzer

import (
	"net"
	"testing"

	"github.com/arthurgray2k/goPorts/internal/process"
	"github.com/arthurgray2k/goPorts/internal/sockets"
)

func TestClassifyExposure(t *testing.T) {
	tests := []struct {
		ip       string
		expected ExposureType
	}{
		{"127.0.0.1", ExposureLocal},
		{"::1", ExposureLocal},
		{"0.0.0.0", ExposureAll},
		{"::", ExposureAll},
		{"192.168.1.50", ExposureSpecific},
		{"10.0.0.1", ExposureSpecific},
	}

	for _, tt := range tests {
		ip := net.ParseIP(tt.ip)
		exp, _ := ClassifyExposure(ip)
		if exp != tt.expected {
			t.Errorf("ClassifyExposure(%s) = %s, expected %s", tt.ip, exp, tt.expected)
		}
	}
}

func TestFilterListeners(t *testing.T) {
	listeners := []Listener{
		{Port: 22, Protocol: "TCP", BindAddress: "0.0.0.0", ProcessName: "sshd", PID: 812, Exposure: ExposureAll},
		{Port: 631, Protocol: "TCP", BindAddress: "127.0.0.1", ProcessName: "cupsd", PID: 1042, Exposure: ExposureLocal},
		{Port: 3000, Protocol: "TCP", BindAddress: "127.0.0.1", ProcessName: "node", PID: 18342, Exposure: ExposureLocal},
		{Port: 5353, Protocol: "UDP", BindAddress: "0.0.0.0", ProcessName: "avahi-daemon", PID: 731, Exposure: ExposureAll},
	}

	// Filter TCP only
	tcpFiltered := FilterListeners(listeners, FilterOptions{TCPOnly: true})
	if len(tcpFiltered) != 3 {
		t.Errorf("TCP filter expected 3 items, got %d", len(tcpFiltered))
	}

	// Filter UDP only
	udpFiltered := FilterListeners(listeners, FilterOptions{UDPOnly: true})
	if len(udpFiltered) != 1 || udpFiltered[0].Port != 5353 {
		t.Errorf("UDP filter expected port 5353, got %+v", udpFiltered)
	}

	// Filter Local only
	localFiltered := FilterListeners(listeners, FilterOptions{LocalOnly: true})
	if len(localFiltered) != 2 {
		t.Errorf("Local filter expected 2 items, got %d", len(localFiltered))
	}

	// Filter External only
	extFiltered := FilterListeners(listeners, FilterOptions{ExternalOnly: true})
	if len(extFiltered) != 2 {
		t.Errorf("External filter expected 2 items, got %d", len(extFiltered))
	}

	// Filter by Port 3000
	portFiltered := FilterListeners(listeners, FilterOptions{Port: 3000})
	if len(portFiltered) != 1 || portFiltered[0].ProcessName != "node" {
		t.Errorf("Port 3000 filter failed, got %+v", portFiltered)
	}

	// Filter by Process "sshd"
	procFiltered := FilterListeners(listeners, FilterOptions{ProcessName: "sshd"})
	if len(procFiltered) != 1 || procFiltered[0].Port != 22 {
		t.Errorf("Process sshd filter failed, got %+v", procFiltered)
	}
}

func TestAnalyzeListeners(t *testing.T) {
	entries := []sockets.Entry{
		{Protocol: "TCP", LocalIP: net.ParseIP("127.0.0.1"), LocalPort: 3000, State: "LISTEN", UID: 1000, Inode: 500},
	}
	procMap := map[uint64]process.ProcessInfo{
		500: {PID: 1234, Name: "node"},
	}

	res := AnalyzeListeners(entries, procMap, nil)
	if len(res) != 1 {
		t.Fatalf("expected 1 listener, got %d", len(res))
	}
	if res[0].ProcessName != "node" || res[0].PID != 1234 || res[0].Exposure != ExposureLocal {
		t.Errorf("unexpected listener state: %+v", res[0])
	}
}
