package nodekit

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"
	"sync"

	keywire "github.com/Bowl42/keywire/go"
	"github.com/Bowl42/keywire/go/internal/roster"
)

// CheckRelays refuses a relay list keywire does not take: more than keywire.MaxRelays
// URLs, duplicates, or one keywire.ValidEndpoint refuses.
func CheckRelays(urls []string) error {
	if len(urls) > keywire.MaxRelays || len(slices.Compact(slices.Sorted(slices.Values(urls)))) != len(urls) || slices.ContainsFunc(urls, invalidEndpoint) {
		return errors.New("nodekit: a relay list is at most 256 distinct ws or wss URLs keywire takes")
	}
	return nil
}

// RelayStore keeps a relay list.
type RelayStore interface {
	// Load returns the list kept, empty if there is none.
	Load() ([]string, error)
	Save([]string) error
}

// RelayFile keeps the relay list in a file at path.
func RelayFile(path string) RelayStore { return relayFile{path} }

type relayFile struct{ path string }

type relaysJSON struct {
	Version int      `json:"version"`
	URLs    []string `json:"urls"`
}

const maxRelayFile = 36 << 10

func (f relayFile) Load() ([]string, error) {
	legacy, err := loadRelayFile(f.path)
	if err != nil {
		return nil, err
	}
	if legacy == nil {
		return nil, nil
	}
	b, ok, err := readFile(f.path+".full", maxRelayFile)
	if err != nil || !ok {
		return legacy, err
	}
	var full struct {
		relaysJSON
		BootstrapModified int64 `json:"bootstrap_modified"`
	}
	if err := strictJSON(b, &full); err != nil || full.Version != 1 || full.URLs == nil || CheckRelays(full.URLs) != nil {
		return nil, fmt.Errorf("nodekit: invalid complete relay list")
	}
	stat, err := os.Stat(f.path)
	if err != nil {
		return nil, err
	}
	if full.BootstrapModified == stat.ModTime().UnixNano() && slices.Equal(full.URLs[:min(len(full.URLs), roster.MaxRelays)], legacy) {
		return full.URLs, nil
	}
	return legacy, nil
}

func loadRelayFile(path string) ([]string, error) {
	b, ok, err := readFile(path, maxRelayFile)
	if err != nil || !ok {
		return nil, err
	}
	var j relaysJSON
	if err := strictJSON(b, &j); err != nil || j.Version != 1 || j.URLs == nil || CheckRelays(j.URLs) != nil {
		return nil, fmt.Errorf("nodekit: %s is not a relay list as nodekit writes it", path)
	}
	return j.URLs, nil
}

func (f relayFile) Save(urls []string) error {
	if urls == nil {
		urls = []string{}
	}
	if err := CheckRelays(urls); err != nil {
		return err
	}
	b, err := json.Marshal(relaysJSON{Version: 1, URLs: urls[:min(len(urls), roster.MaxRelays)]})
	if err != nil {
		return err
	}
	if err := writeFile(f.path, b); err != nil {
		return err
	}
	stat, err := os.Stat(f.path)
	if err != nil {
		return err
	}
	full, err := json.Marshal(struct {
		relaysJSON
		BootstrapModified int64 `json:"bootstrap_modified"`
	}{relaysJSON{Version: 1, URLs: urls}, stat.ModTime().UnixNano()})
	if err != nil {
		return err
	}
	return writeFile(f.path+".full", full)
}

// Relays is the relay list a device registers at, kept in a RelayStore:
// URLs is a keywire.Config.Relays.
type Relays struct {
	store RelayStore
	// Changed, if set, is called with each list Set keeps, in order: the
	// place to publish it and to call the Network's NetworkChanged.
	Changed func([]string)

	mu   sync.Mutex
	urls []string
}

// OpenRelays opens the relay list store keeps.
func OpenRelays(store RelayStore) (*Relays, error) {
	urls, err := store.Load()
	if err != nil {
		return nil, err
	}
	if err := CheckRelays(urls); err != nil {
		return nil, err
	}
	return &Relays{store: store, urls: urls}, nil
}

// URLs is the list, in the order to dial.
func (r *Relays) URLs() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.urls)
}

// Set keeps urls as the list.
func (r *Relays) Set(urls []string) error {
	if err := CheckRelays(urls); err != nil {
		return err
	}
	urls = slices.Clone(urls)
	r.mu.Lock()
	defer r.mu.Unlock()
	if err := r.store.Save(urls); err != nil {
		return err
	}
	r.urls = urls
	if r.Changed != nil {
		r.Changed(slices.Clone(urls))
	}
	return nil
}
