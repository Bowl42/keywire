package nodekit

import (
	"encoding/json"
	"fmt"

	keywire "github.com/openvandra/keywire/go"
	"github.com/openvandra/keywire/go/internal/roster"
)

// RosterFile keeps a roster's records in a file at path. The roster checks
// them again as it opens.
func RosterFile(path string) keywire.RosterStore { return rosterFile{path} }

type rosterFile struct{ path string }

type rosterJSON struct {
	Version int      `json:"version"`
	Records [][]byte `json:"records"`
}

// maxRosterFile bounds the file: the largest roster in base64, each record
// padded and quoted with a comma after it, and the rest of the JSON.
const maxRosterFile = roster.MaxRosterSize/3*4 + 7*roster.MaxRecords + 64

func (f rosterFile) Load() ([][]byte, error) {
	b, ok, err := readFile(f.path, maxRosterFile)
	if err != nil || !ok {
		return nil, err
	}
	var j rosterJSON
	if err := strictJSON(b, &j); err != nil || j.Version != 1 || j.Records == nil || len(j.Records) > roster.MaxRecords {
		return nil, fmt.Errorf("nodekit: %s is not a roster file as nodekit writes it", f.path)
	}
	return j.Records, nil
}

func (f rosterFile) Save(records [][]byte) error {
	if records == nil {
		records = [][]byte{}
	}
	b, err := json.Marshal(rosterJSON{Version: 1, Records: records})
	if err != nil {
		return err
	}
	return writeFile(f.path, b)
}
