package raft

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

// fsys is the plugin's directory: the write-ahead log needs no more, and
// crash tests replace it with one that loses what was not synced.
type fsys interface {
	// Create makes a new, empty file for appending.
	Create(name string) (wfile, error)
	// OpenAppend opens an existing file without changing its contents.
	OpenAppend(name string) (wfile, error)
	// Resume opens an existing file for appending after truncating it to
	// size, and syncs the truncation.
	Resume(name string, size int64) (wfile, error)
	ReadFile(name string) ([]byte, error)
	// List names the files whose name has suffix.
	List(suffix string) ([]string, error)
	Remove(name string) error
	// Rename replaces newName with oldName's file.
	Rename(oldName, newName string) error
	// SyncDir makes creations, renames and removals durable.
	SyncDir() error
}

type wfile interface {
	Write(p []byte) (int, error)
	Sync() error
	Close() error
}

// osFS is a real directory.
type osFS string

func (d osFS) path(name string) string { return filepath.Join(string(d), name) }

func (d osFS) Create(name string) (wfile, error) {
	if err := os.MkdirAll(string(d), 0o700); err != nil {
		return nil, err
	}
	return os.OpenFile(d.path(name), os.O_CREATE|os.O_EXCL|os.O_WRONLY|os.O_APPEND, 0o600)
}

func (d osFS) OpenAppend(name string) (wfile, error) {
	return os.OpenFile(d.path(name), os.O_WRONLY|os.O_APPEND, 0o600)
}

func (d osFS) Resume(name string, size int64) (wfile, error) {
	// Windows append-only handles lack the write access needed to truncate.
	if err := os.Truncate(d.path(name), size); err != nil {
		return nil, err
	}
	f, err := d.OpenAppend(name)
	if err != nil {
		return nil, err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return nil, err
	}
	return f, nil
}

func (d osFS) ReadFile(name string) ([]byte, error) { return os.ReadFile(d.path(name)) }

func (d osFS) List(suffix string) ([]string, error) {
	ents, err := os.ReadDir(string(d))
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []string
	for _, e := range ents {
		if !e.IsDir() && strings.HasSuffix(e.Name(), suffix) {
			out = append(out, e.Name())
		}
	}
	return out, nil
}

func (d osFS) Remove(name string) error { return os.Remove(d.path(name)) }

func (d osFS) Rename(oldName, newName string) error {
	return os.Rename(d.path(oldName), d.path(newName))
}

// SyncDir syncs the directory; Windows makes a file's creation durable
// with the file and cannot sync a directory.
func (d osFS) SyncDir() error {
	if runtime.GOOS == "windows" {
		return nil
	}
	f, err := os.Open(string(d))
	if err != nil {
		return err
	}
	err = f.Sync()
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	return err
}
