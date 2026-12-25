// Package drill exercises a replicated document under network and storage failures.
package drill

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"

	"github.com/openvandra/keywire/go/consensus"
)

// Revision is where an entry last changed: the commit's epoch and index.
type Revision struct {
	Epoch consensus.Epoch
	Index uint64
}

// Command kinds.
const (
	KindPut      = "put"
	KindGrant    = "grant"
	KindRestrict = "restrict"
	KindConfirm  = "confirm"
	KindAllow    = "confirm_grant"
)

// Command is one log entry's payload. Every precondition is checked when
// the entry is applied, on every Node alike.
type Command struct {
	Op          string       `json:"op"`
	Kind        string       `json:"kind"`
	Key         string       `json:"key,omitempty"`
	Value       string       `json:"value,omitempty"`
	IfRevision  *Revision    `json:"if_revision,omitempty"`
	IfAbsent    bool         `json:"if_absent,omitempty"`
	Grant       *Grant       `json:"grant,omitempty"`
	Restriction *Restriction `json:"restriction,omitempty"`
}

func (c Command) encode() []byte {
	b, err := json.Marshal(c)
	if err != nil {
		panic(err)
	}
	return b
}

func (c Command) digest() string {
	c.Op = ""
	return fmt.Sprintf("%x", sha256.Sum256(c.encode()))
}

func decodeCommand(b []byte) (Command, bool) {
	var c Command
	return c, json.Unmarshal(b, &c) == nil && c.Op != ""
}

// Result codes.
const (
	OK               = "ok"
	RevisionMismatch = "revision_mismatch"
	Exists           = "exists"
	OpConflict       = "op_conflict"
	Refused          = "refused"
)

// Result is what the state machine produced for an entry, the only answer
// a write ever gets.
type Result struct {
	Code   string   `json:"code"`
	Rev    Revision `json:"rev"`
	Digest string   `json:"digest"`
	// At is where the entry was applied.
	At Revision `json:"at"`
}

// Grant is a widening that a person gave. After names, per restriction
// record, the hi it supersedes.
type Grant struct {
	Target string            `json:"target"`
	Gen    uint64            `json:"gen"`
	Perm   string            `json:"perm"`
	Risk   string            `json:"risk"`
	After  map[string]uint64 `json:"after,omitempty"`
}

// Risks that a forced recovery suspends until a person confirms them.
func (g Grant) suspendable() bool { return g.Risk == "high" || g.Risk == "critical" }

// Restriction is one origin's cumulative record for a target generation
// and effect: Hi is the highest seq the origin allocated.
type Restriction struct {
	Target string `json:"target"`
	Gen    uint64 `json:"gen"`
	Effect string `json:"effect"`
	Origin uint64 `json:"origin"`
	Hi     uint64 `json:"hi"`
	By     string `json:"by"`
}

// Key identifies the record: target, generation, effect, origin.
func (r Restriction) Key() string {
	return fmt.Sprintf("%s/%d/%s/%d", r.Target, r.Gen, r.Effect, r.Origin)
}

// Restricts reports whether the record narrows perm on target's gen.
func (r Restriction) Restricts(target string, gen uint64, perm string) bool {
	return r.Target == target && r.Gen == gen && (r.Effect == "disable" || r.Effect == "revoke:"+perm)
}
