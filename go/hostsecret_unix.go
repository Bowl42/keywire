//go:build !windows

package keywire

import (
	"errors"
	"os"
)

// checkSecretFile refuses a secret file others than its owner may read or
// write: any group or other permission bit.
func checkSecretFile(_ *os.File, fi os.FileInfo) error {
	if fi.Mode().Perm()&0o077 != 0 {
		return errors.New("keywire: loopback secret file open to others than its owner")
	}
	return nil
}

// createSecretTemp makes a file under dir for a new secret, its owner's
// alone from its making: os.CreateTemp makes it with mode 0600, which no
// umask widens.
func createSecretTemp(dir string) (*os.File, error) {
	return os.CreateTemp(dir, ".loopback-secret-*")
}
