package group

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/openvandra/keywire/go/consensus"
)

// errNotYet refuses a snapshot whose blob is still on its way.
var errNotYet = errors.New("group: snapshot not fetched yet")

const (
	// keptSnapshots is how many of its own snapshots a Node keeps to
	// serve: the newest, which the plugin's log starts from, and the one
	// before. maxOwn bounds those written and not yet compacted to.
	keptSnapshots = 2
	maxOwn        = keptSnapshots + 2
	// stagedSnapshots bounds fetched snapshots not yet installed.
	stagedSnapshots = 2
	fetchTimeout    = 2 * time.Minute
)

// snapshots are the kernel's snapshot blobs: its own, in files synced
// before the plugin may compact up to them, and fetched ones, in memory
// until installed.
type snapshots struct {
	dir string
	// own are this Node's blobs, oldest first: the order is in their
	// names, so it survives a restart.
	own  [][32]byte
	seq  map[[32]byte]uint64
	next uint64
	// pinned are the blobs the plugin's log may name: never evicted.
	pinned map[[32]byte]bool
	staged map[[32]byte][]byte
	order  [][32]byte
	// fetching is the digest being downloaded; done receives it.
	fetching [32]byte
	done     chan fetched
}

type fetched struct {
	digest [32]byte
	body   []byte
}

func openSnapshots(dir string) (*snapshots, error) {
	s := &snapshots{dir: filepath.Join(dir, "snapshots"), staged: map[[32]byte][]byte{}, done: make(chan fetched, 1),
		seq: map[[32]byte]uint64{}, pinned: map[[32]byte]bool{}}
	if err := os.MkdirAll(s.dir, 0o700); err != nil {
		return nil, err
	}
	ents, err := os.ReadDir(s.dir)
	if err != nil {
		return nil, err
	}
	for _, e := range ents {
		var d [32]byte
		var seq uint64
		name, ok := strings.CutSuffix(e.Name(), ".snap")
		seqHex, digest, ok2 := strings.Cut(name, "-")
		b, err := hex.DecodeString(digest)
		_, err2 := fmt.Sscanf(seqHex, "%016x", &seq)
		if !ok || !ok2 || err != nil || err2 != nil || len(b) != 32 || len(seqHex) != 16 {
			_ = os.Remove(filepath.Join(s.dir, e.Name()))
			continue
		}
		copy(d[:], b)
		s.own, s.seq[d], s.next = append(s.own, d), seq, max(s.next, seq+1)
	}
	slices.SortFunc(s.own, func(a, b [32]byte) int { return cmp.Compare(s.seq[a], s.seq[b]) })
	// Which one the log names is read from the log once the plugin has
	// started (settle); until then none is evicted.
	for _, d := range s.own {
		s.pinned[d] = true
	}
	return s, nil
}

func (s *snapshots) path(d [32]byte) string {
	return filepath.Join(s.dir, fmt.Sprintf("%016x-%s.snap", s.seq[d], hex.EncodeToString(d[:])))
}

// get answers a blob this Node holds, its own or fetched.
func (s *snapshots) get(d [32]byte) ([]byte, bool) {
	if b, ok := s.staged[d]; ok {
		return b, true
	}
	if !slices.Contains(s.own, d) {
		return nil, false
	}
	b, err := os.ReadFile(s.path(d))
	if err != nil || sha256.Sum256(b) != d {
		return nil, false
	}
	return b, true
}

// put writes body as one of this Node's own, synced. Until the log
// names it, it evicts none the log may name.
func (s *snapshots) put(body []byte) ([32]byte, error) {
	d := sha256.Sum256(body)
	if slices.Contains(s.own, d) {
		return d, nil
	}
	s.seq[d] = s.next
	if err := writeSynced(s.path(d), body); err != nil {
		delete(s.seq, d)
		return d, err
	}
	s.next++
	s.own = append(s.own, d)
	for i := 0; len(s.own) > maxOwn && i < len(s.own); {
		if s.pinned[s.own[i]] || s.own[i] == d {
			i++
			continue
		}
		s.evict(i)
	}
	return d, nil
}

// named records that the plugin's log now names d: the blobs before the
// one kept beside it are evicted.
func (s *snapshots) named(d [32]byte) {
	clear(s.pinned)
	s.pinned[d] = true
	kept := 0
	for i := len(s.own) - 1; i >= 0; i-- {
		switch {
		case s.own[i] == d:
		case kept < keptSnapshots-1:
			kept++
		default:
			s.evict(i)
		}
	}
}

func (s *snapshots) evict(i int) {
	_ = os.Remove(s.path(s.own[i]))
	delete(s.seq, s.own[i])
	s.own = slices.Delete(s.own, i, i+1)
}

// settle evicts what the log no longer names, once it names d.
func (s *snapshots) settle(d [32]byte) {
	if d != ([32]byte{}) && slices.Contains(s.own, d) && (len(s.pinned) != 1 || !s.pinned[d]) {
		s.named(d)
	}
}

// keep writes an installed snapshot as one of this Node's own. The log
// names it only once the plugin has recorded it: until then it and the
// one the log names now are both kept.
func (s *snapshots) keep(d [32]byte) error {
	b, ok := s.staged[d]
	if !ok {
		return nil
	}
	s.pinned[d] = true
	if _, err := s.put(b); err != nil {
		delete(s.pinned, d)
		return err
	}
	clear(s.staged)
	s.order = nil
	return nil
}

// download fetches d from a member in the background, one at a time;
// Tick stages what arrived.
func (s *snapshots) download(n *Node, from uint64, d [32]byte) {
	if s.fetching != ([32]byte{}) {
		return
	}
	s.fetching = d
	tr := n.cfg.Transport
	n.cfg.Go(func() {
		ctx, cancel := context.WithTimeout(context.Background(), fetchTimeout)
		defer cancel()
		body, err := tr.Fetch(ctx, from, d)
		if err != nil || sha256.Sum256(body) != d {
			body = nil
		}
		s.done <- fetched{d, body}
	})
}

// arrived stages a downloaded blob, keeping the newest few.
func (s *snapshots) arrived() {
	select {
	case f := <-s.done:
		s.fetching = [32]byte{}
		if f.body == nil {
			return
		}
		s.staged[f.digest] = f.body
		s.order = append(s.order, f.digest)
		for len(s.order) > stagedSnapshots {
			delete(s.staged, s.order[0])
			s.order = s.order[1:]
		}
	default:
	}
}

// ServeSnapshot answers from's request for one of this Node's own
// snapshots: from is a member of this Node's configuration, learners
// included, or one the change under way adds. A Node removed never reads
// the state again, though it knows a digest. The blob is read and hashed
// outside the lock: ticks and messages go on meanwhile, and one evicted
// meanwhile is not served.
func (n *Node) ServeSnapshot(from uint64, d [32]byte) ([]byte, bool) {
	n.mu.Lock()
	isFrom := func(m consensus.Member) bool { return m.ID == from }
	asks := slices.ContainsFunc(n.cons.Members(), isFrom) || n.change != nil && slices.ContainsFunc(n.change.target, isFrom)
	own := asks && slices.Contains(n.snaps.own, d)
	path := n.snaps.path(d)
	n.mu.Unlock()
	if !own {
		return nil, false
	}
	b, err := os.ReadFile(path)
	if err != nil || sha256.Sum256(b) != d {
		return nil, false
	}
	return b, true
}

// snapshot writes the applied state as one of this Node's blobs and
// returns its ref.
func (n *Node) snapshot() (consensus.SnapshotRef, error) {
	d, err := n.snaps.put(n.m.Encode())
	return consensus.SnapshotRef{Epoch: n.m.Epoch(), Index: n.m.Applied(), Digest: d}, err
}

// maybeSnapshot takes a snapshot every SnapEvery entries or SnapBytes of
// them, and after every membership change: raft refuses a snapshot whose
// configuration does not hold the receiver, so a member just added
// could not catch up from an older one.
func (n *Node) maybeSnapshot() {
	conf := fmt.Sprint(n.cons.Members())
	if n.m.Applied()-n.lastSnap < n.cfg.SnapEvery && n.snapBytes < n.cfg.SnapBytes && conf == n.snapConf {
		return
	}
	ref, err := n.snapshot()
	if err != nil {
		n.fail(err)
		return
	}
	if err := n.cons.Compact(ref); err == nil {
		n.snaps.named(ref.Digest)
		n.lastSnap, n.snapBytes, n.snapConf = ref.Index, 0, conf
	}
}

func writeSynced(path string, b []byte) error {
	if err := writeRenamed(path, b); err != nil {
		return err
	}
	return syncDir(filepath.Dir(path))
}

// writeRenamed syncs the file. The caller syncs its parent directory.
func writeRenamed(path string, b []byte) error {
	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(b); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// syncDir makes creations, renames and removals in dir durable; Windows
// makes them durable with the file and cannot sync a directory.
func syncDir(dir string) error {
	if runtime.GOOS == "windows" {
		return nil
	}
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	err = d.Sync()
	if cerr := d.Close(); err == nil {
		err = cerr
	}
	return err
}
