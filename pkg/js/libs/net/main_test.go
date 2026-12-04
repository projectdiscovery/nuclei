package net

import (
	"os"
	"path/filepath"
	"testing"
)

// TestMain points the dialer at a hosts file that maps localhost, since the
// Windows hosts file does not list it and the tests dial hostname targets.
func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "nuclei-net-test")
	if err != nil {
		panic(err)
	}
	hosts := filepath.Join(dir, "hosts")
	if err := os.WriteFile(hosts, []byte("127.0.0.1 localhost\n"), 0o600); err != nil {
		panic(err)
	}
	_ = os.Setenv("HOSTS_PATH", hosts)
	code := m.Run()
	_ = os.RemoveAll(dir)
	os.Exit(code)
}
