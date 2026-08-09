package process

import (
	"os"
	"path/filepath"
	"testing"
)

func TestMapSocketsToProcesses(t *testing.T) {
	tempProc := t.TempDir()

	// Create pid 1234
	pidDir := filepath.Join(tempProc, "1234")
	fdDir := filepath.Join(pidDir, "fd")
	if err := os.MkdirAll(fdDir, 0755); err != nil {
		t.Fatalf("failed to create temp dir: %v", err)
	}

	// Create non-numeric dir to test ignoring non-pid dirs
	_ = os.MkdirAll(filepath.Join(tempProc, "net"), 0755)

	// Create comm
	if err := os.WriteFile(filepath.Join(pidDir, "comm"), []byte("my-service\n"), 0644); err != nil {
		t.Fatalf("failed to write comm: %v", err)
	}

	// Create symlink fd/3 -> socket:[9999]
	symlinkPath := filepath.Join(fdDir, "3")
	if err := os.Symlink("socket:[9999]", symlinkPath); err != nil {
		t.Fatalf("failed to create symlink: %v", err)
	}

	// Create regular file in fd to test non-socket symlinks
	_ = os.WriteFile(filepath.Join(fdDir, "4"), []byte("dummy"), 0644)

	mapper := NewMapper(tempProc)
	mapping, err := mapper.MapSocketsToProcesses()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	info, exists := mapping[9999]
	if !exists {
		t.Fatalf("expected inode 9999 in mapping")
	}

	if info.PID != 1234 {
		t.Errorf("expected PID 1234, got %d", info.PID)
	}
	if info.Name != "my-service" {
		t.Errorf("expected process name my-service, got %s", info.Name)
	}
}

func TestMapSocketsToProcessesReadProcErr(t *testing.T) {
	mapper := NewMapper("/nonexistent_path_12345")
	_, err := mapper.MapSocketsToProcesses()
	if err == nil {
		t.Errorf("expected error for nonexistent proc path")
	}
}

func TestResolveUser(t *testing.T) {
	mapper := NewMapper("")
	rootUser := mapper.ResolveUser(0)
	if rootUser != "root" {
		t.Errorf("expected UID 0 to resolve to root, got %s", rootUser)
	}

	// Test caching
	cachedRoot := mapper.ResolveUser(0)
	if cachedRoot != "root" {
		t.Errorf("expected cached UID 0 to resolve to root, got %s", cachedRoot)
	}

	// Test unknown high UID
	unknownUser := mapper.ResolveUser(999999)
	if unknownUser != "999999" {
		t.Errorf("expected UID 999999 to resolve to 999999 string, got %s", unknownUser)
	}
}
