package raft

import (
	"errors"
	"maps"
	"slices"
	"strings"
)

// memFS is a directory that loses, on crash, what was not synced: a
// file's unsynced bytes (or, torn, part of them) and files whose creation
// the directory never synced. crashAt makes the n-th sync, of a file or
// the directory, fail and crash it.
type memFS struct {
	files   map[string]*memFile
	durable map[string]bool
	// tear keeps half of each file's unsynced bytes on crash.
	tear bool
	// createDurable makes a creation durable at once, as some file
	// systems do, so a crash may leave a file with only part of its
	// contents.
	createDurable  bool
	syncs, crashAt int
	crashed        bool
	// shared refuses, as Windows does, to rename or remove a file still
	// open.
	shared bool
}

type memFile struct {
	fs              *memFS
	synced, pending []byte
	// open counts the handles not closed.
	open int
}

var errShared = errors.New("memfs: the file is open")

var errCrash = errors.New("memfs: crashed")

func newMemFS() *memFS { return &memFS{files: map[string]*memFile{}, durable: map[string]bool{}} }

func (m *memFS) Create(name string) (wfile, error) {
	if m.crashed {
		return nil, errCrash
	}
	if m.files[name] != nil {
		return nil, errors.New("memfs: exists")
	}
	f := &memFile{fs: m, open: 1}
	m.files[name] = f
	m.durable[name] = m.createDurable
	return f, nil
}

func (m *memFS) OpenAppend(name string) (wfile, error) {
	if m.files[name] == nil {
		return nil, errors.New("memfs: no such file")
	}
	m.files[name].open++
	return m.files[name], nil
}

func (m *memFS) Resume(name string, size int64) (wfile, error) {
	f := m.files[name]
	if f == nil {
		return nil, errors.New("memfs: no such file")
	}
	all := append(f.synced, f.pending...)
	f.synced, f.pending = slices.Clone(all[:size]), nil
	f.open++
	return f, nil
}

func (m *memFS) ReadFile(name string) ([]byte, error) {
	f := m.files[name]
	if f == nil {
		return nil, errors.New("memfs: no such file")
	}
	return append(slices.Clone(f.synced), f.pending...), nil
}

func (m *memFS) List(suffix string) ([]string, error) {
	var out []string
	for n := range m.files {
		if strings.HasSuffix(n, suffix) {
			out = append(out, n)
		}
	}
	return out, nil
}

func (m *memFS) Remove(name string) error {
	if f := m.files[name]; m.shared && f != nil && f.open > 0 {
		return errShared
	}
	delete(m.files, name)
	delete(m.durable, name)
	return nil
}

// Rename is durable only once the directory is synced: a crash before
// loses the file under either name.
func (m *memFS) Rename(oldName, newName string) error {
	f := m.files[oldName]
	if f == nil {
		return errors.New("memfs: no such file")
	}
	if m.shared && f.open > 0 {
		return errShared
	}
	m.files[newName], m.durable[newName] = f, false
	delete(m.files, oldName)
	delete(m.durable, oldName)
	return nil
}

func (m *memFS) SyncDir() error {
	if err := m.sync(); err != nil {
		return err
	}
	for n := range m.files {
		m.durable[n] = true
	}
	return nil
}

// sync counts a sync and crashes at crashAt.
func (m *memFS) sync() error {
	if m.crashed {
		return errCrash
	}
	m.syncs++
	if m.syncs == m.crashAt {
		m.crash()
		return errCrash
	}
	return nil
}

// crash drops what was not durable; the directory is usable again after.
func (m *memFS) crash() {
	for _, n := range slices.Collect(maps.Keys(m.files)) {
		f := m.files[n]
		if !m.durable[n] {
			delete(m.files, n)
			continue
		}
		if m.tear {
			f.synced = append(f.synced, f.pending[:len(f.pending)/2]...)
		}
		f.pending, f.open = nil, 0
	}
	m.crashed = true
}

// reopen ends a crash, as a restart does.
func (m *memFS) reopen() { m.crashed = false }

// durableLast is the last index a crash now would keep, and the commit.
func (m *memFS) durableLast() (last, commit uint64) {
	c := newMemFS()
	for n, f := range m.files {
		if m.durable[n] {
			c.files[n], c.durable[n] = &memFile{fs: c, synced: slices.Clone(f.synced)}, true
		}
	}
	st, ok, err := openStore(c)
	if err != nil || !ok {
		return 0, 0
	}
	last, _ = st.LastIndex()
	hs, _, _ := st.InitialState()
	return last, hs.GetCommit()
}

func (f *memFile) Write(p []byte) (int, error) {
	if f.fs.crashed {
		return 0, errCrash
	}
	f.pending = append(f.pending, p...)
	return len(p), nil
}

func (f *memFile) Sync() error {
	if err := f.fs.sync(); err != nil {
		return err
	}
	f.synced, f.pending = append(f.synced, f.pending...), nil
	return nil
}

func (f *memFile) Close() error {
	f.open = max(f.open-1, 0)
	return nil
}
