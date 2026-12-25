package drill

import (
	"crypto/sha256"
	"encoding/json"

	"github.com/openvandra/keywire/go/consensus"
)

const (
	// maxOps bounds the operation ledger kept in the document.
	maxOps = 1024
	// maxLineage bounds the recoveries a document remembers.
	maxLineage = 64
	// maxDiscarded bounds the ops listed after an adoption; Lost covers
	// the rest.
	maxDiscarded = 4 * maxOps
)

// Item is one versioned entry of the document.
type Item struct {
	Value string   `json:"value"`
	Rev   Revision `json:"rev"`
}

// Doc is the replicated state machine: what every Node applies from the
// log, snapshots and hashes.
type Doc struct {
	Epoch      consensus.Epoch        `json:"epoch"`
	Applied    uint64                 `json:"applied"`
	Items      map[string]Item        `json:"items"`
	Grants     map[string]Grant       `json:"grants"`
	Records    map[string]Restriction `json:"records"`
	Ops        map[string]Result      `json:"ops"`
	OpOrder    []string               `json:"op_order"`
	Recovering bool                   `json:"recovering"`
	Suspended  map[string]bool        `json:"suspended"`
	// Lineage is, for every forced recovery this state descends from,
	// the state it started from: the epoch and the index applied.
	Lineage []Revision `json:"lineage"`
	// Since is where the oldest recovery kept in Lineage started, once
	// older ones were dropped: the ancestry up to it is unknown, and
	// never reported as discarded.
	Since uint64 `json:"since"`
}

// Holds reports whether an entry applied at rev is part of this state:
// in its own epoch, or in an earlier one up to where a recovery forked.
func (d *Doc) Holds(rev Revision) bool {
	if rev.Epoch == d.Epoch || rev.Index <= d.Since {
		return true
	}
	for _, f := range d.Lineage {
		if f.Epoch == rev.Epoch && rev.Index <= f.Index {
			return true
		}
	}
	return false
}

// Span is the applied indexes (From, To] of one epoch.
type Span struct {
	Epoch    consensus.Epoch
	From, To uint64
}

// history is the spans of every epoch this state holds entries of: each
// recovery's epoch up to its fork, then its own epoch, from where its
// known ancestry starts.
func (d *Doc) history() []Span {
	var out []Span
	from := d.Since
	for _, f := range d.Lineage {
		if f.Index > from {
			out = append(out, Span{Epoch: f.Epoch, From: from, To: f.Index})
		}
		from = f.Index
	}
	if d.Applied > from {
		out = append(out, Span{Epoch: d.Epoch, From: from, To: d.Applied})
	}
	return out
}

// missing is the part of s this state does not hold.
func (d *Doc) missing(s Span) []Span {
	if s.Epoch == d.Epoch || s.To <= d.Since {
		return nil
	}
	s.From = max(s.From, d.Since)
	for _, f := range d.Lineage {
		if f.Epoch == s.Epoch {
			if f.Index >= s.To {
				return nil
			}
			s.From = max(s.From, f.Index)
		}
	}
	return []Span{s}
}

func newDoc(epoch consensus.Epoch) *Doc {
	return &Doc{
		Epoch:     epoch,
		Items:     map[string]Item{},
		Grants:    map[string]Grant{},
		Records:   map[string]Restriction{},
		Ops:       map[string]Result{},
		Suspended: map[string]bool{},
	}
}

func (d *Doc) encode() []byte {
	b, err := json.Marshal(d)
	if err != nil {
		panic(err)
	}
	return b
}

func decodeDoc(b []byte) (*Doc, error) {
	d := newDoc(consensus.Epoch{})
	if err := json.Unmarshal(b, d); err != nil {
		return nil, err
	}
	return d, nil
}

func (d *Doc) clone() *Doc {
	c, err := decodeDoc(d.encode())
	if err != nil {
		panic(err)
	}
	return c
}

// Hash covers the replicated state only; never a Node's own restrictions
// not yet committed, and not the applied index it is compared at.
func (d *Doc) Hash() [32]byte {
	c := *d
	c.Applied = 0
	return sha256.Sum256(c.encode())
}

func grantKey(target, perm string) string { return "grant/" + target + "/" + perm }

// apply runs one committed command. It is deterministic: every check
// reads only the document and the entry.
func (d *Doc) apply(index uint64, c Command) Result {
	rev := Revision{Epoch: d.Epoch, Index: index}
	dig := c.digest()
	if prev, ok := d.Ops[c.Op]; ok {
		if prev.Digest != dig {
			return Result{Code: OpConflict, Digest: dig}
		}
		return prev
	}
	res := d.run(rev, c)
	res.Digest, res.At = dig, rev
	d.Ops[c.Op] = res
	d.OpOrder = append(d.OpOrder, c.Op)
	if len(d.OpOrder) > maxOps {
		delete(d.Ops, d.OpOrder[0])
		d.OpOrder = d.OpOrder[1:]
	}
	return res
}

func (d *Doc) run(rev Revision, c Command) Result {
	switch c.Kind {
	case KindPut:
		cur, ok := d.Items[c.Key]
		if c.IfAbsent && ok {
			return Result{Code: Exists, Rev: cur.Rev}
		}
		if c.IfRevision != nil && (!ok || cur.Rev != *c.IfRevision) {
			return Result{Code: RevisionMismatch, Rev: cur.Rev}
		}
		d.Items[c.Key] = Item{Value: c.Value, Rev: rev}
	case KindGrant:
		if c.Grant == nil {
			return Result{Code: Refused}
		}
		k := grantKey(c.Grant.Target, c.Grant.Perm)
		d.Grants[k] = *c.Grant
		// Accepted while recovering, applied only once a person
		// confirms.
		if d.Recovering {
			d.Suspended[k] = true
		} else {
			delete(d.Suspended, k)
		}
	case KindRestrict:
		r := c.Restriction
		if r == nil {
			return Result{Code: Refused}
		}
		if r.Hi > d.Records[r.Key()].Hi {
			d.Records[r.Key()] = *r
		}
	case KindConfirm:
		// Grants of low risk accepted while recovering apply now; high
		// and critical ones wait for their own confirmation.
		d.Recovering = false
		for k := range d.Suspended {
			if !d.Grants[k].suspendable() {
				delete(d.Suspended, k)
			}
		}
	case KindAllow:
		delete(d.Suspended, c.Key)
	default:
		return Result{Code: Refused}
	}
	return Result{Code: OK, Rev: rev}
}
