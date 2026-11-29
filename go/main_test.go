package keywire

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

// TestMain keeps the tests' loopback secret in a directory of their own,
// removed at the end: a test never writes into the user's cache
// directory.
func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "keywire-test-")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	defaultHostSecretFile = func() string { return filepath.Join(dir, "loopback-secret") }
	code := m.Run()
	_ = os.RemoveAll(dir)
	os.Exit(code)
}
