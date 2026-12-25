package nodekit

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	keywire "github.com/openvandra/keywire/go"
	"github.com/openvandra/keywire/go/internal/roster"
)

// GuestRosterDir keeps a Node's guest rosters in the directory dir, which
// must exist: one file <id>.json for each tracked guest Network, <id> its
// NetworkID in 64 lowercase hex digits, in RosterFile's form. It keeps
// nothing in memory. A leftover of an interrupted Save is skipped; any
// other entry of dir is an error, so that keywire.New fails rather than
// track less than was saved.
func GuestRosterDir(dir string) keywire.GuestRosterStore { return guestRosterDir{dir} }

type guestRosterDir struct{ dir string }

func (d guestRosterDir) path(id keywire.NetworkID) string {
	return filepath.Join(d.dir, hex.EncodeToString(id[:])+".json")
}

// networkFile returns the Network a file name names, if it is one.
func networkFile(name string) (keywire.NetworkID, bool) {
	stem, ok := strings.CutSuffix(name, ".json")
	if !ok || len(stem) != 64 || strings.ToLower(stem) != stem {
		return keywire.NetworkID{}, false
	}
	b, err := hex.DecodeString(stem)
	if err != nil {
		return keywire.NetworkID{}, false
	}
	return keywire.NetworkID(b), true
}

// leftover reports whether name is a temporary file of an interrupted
// Save: a network file's name, a dot and a suffix.
func leftover(name string) bool {
	i := strings.Index(name, ".json.")
	if i < 0 || i+len(".json.") == len(name) {
		return false
	}
	_, ok := networkFile(name[:i+len(".json")])
	return ok
}

func (d guestRosterDir) Networks() ([]keywire.NetworkID, error) {
	entries, err := os.ReadDir(d.dir)
	if err != nil {
		return nil, err
	}
	var ids []keywire.NetworkID
	for _, e := range entries {
		if id, ok := networkFile(e.Name()); ok && e.Type().IsRegular() {
			ids = append(ids, id)
			continue
		}
		if leftover(e.Name()) {
			continue
		}
		return nil, fmt.Errorf("nodekit: %s holds %q, which is no guest roster", d.dir, e.Name())
	}
	return ids, nil
}

func (d guestRosterDir) Load(id keywire.NetworkID) ([][]byte, error) {
	path := d.path(id)
	b, ok, err := readFile(path, maxRosterFile)
	if err != nil {
		return nil, err
	}
	// A tracked Network's file that is gone fails closed.
	if !ok {
		return nil, fmt.Errorf("%w: %s is missing", keywire.ErrGuestRosterMissing, path)
	}
	var j rosterJSON
	if err := strictJSON(b, &j); err != nil || j.Version != 1 || j.Records == nil || len(j.Records) > roster.MaxRecords {
		return nil, fmt.Errorf("nodekit: %s is not a guest roster file as nodekit writes it", path)
	}
	return j.Records, nil
}

func (d guestRosterDir) Save(id keywire.NetworkID, records [][]byte) error {
	if records == nil {
		records = [][]byte{}
	}
	if len(records) > roster.MaxRecords {
		return errors.New("nodekit: a guest roster of more than 2048 records")
	}
	b, err := json.Marshal(rosterJSON{Version: 1, Records: records})
	if err != nil {
		return err
	}
	return writeFile(d.path(id), b)
}

func (d guestRosterDir) Delete(id keywire.NetworkID) error {
	err := os.Remove(d.path(id))
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	return err
}
