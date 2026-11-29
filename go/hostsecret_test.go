package keywire

import (
	"bytes"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"testing"
)

// TestHostSecret: the secret is made once, 32 bytes for its owner alone,
// and read back by every device after; devices making it at once agree
// on one; a file of another size, or that others may read, is refused.
func TestHostSecret(t *testing.T) {
	path := filepath.Join(t.TempDir(), "keywire", "loopback-secret")
	keys := make([][]byte, 8)
	var wg sync.WaitGroup
	for i := range keys {
		wg.Add(1)
		go func() {
			defer wg.Done()
			keys[i] = (&hostSecret{path: path}).get()
		}()
	}
	wg.Wait()
	for _, k := range keys {
		if len(k) != hostSecretSize || !bytes.Equal(k, keys[0]) {
			t.Fatal("devices disagree on the secret")
		}
	}
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", fi.Mode().Perm())
	}
	if again := (&hostSecret{path: path}).get(); !bytes.Equal(again, keys[0]) {
		t.Fatal("not read back")
	}
	short := filepath.Join(t.TempDir(), "short")
	if err := os.WriteFile(short, make([]byte, 31), 0o600); err != nil {
		t.Fatal(err)
	}
	if (&hostSecret{path: short}).get() != nil {
		t.Fatal("a file of 31 bytes taken")
	}
	if runtime.GOOS != "windows" {
		open := filepath.Join(t.TempDir(), "open")
		if err := os.WriteFile(open, make([]byte, 32), 0o644); err != nil {
			t.Fatal(err)
		}
		if (&hostSecret{path: open}).get() != nil {
			t.Fatal("a file others may read taken")
		}
	}
	kp, _ := GenerateKeypair()
	if _, err := New(Config{App: testApp, Network: testNetwork, Keypair: kp, Roster: networkRoster(t, testNetwork), LoopbackSecretFile: "relative/secret"}); err == nil {
		t.Fatal("a relative secret file taken")
	}
}
