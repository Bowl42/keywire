package roster

import (
	"bytes"
	"slices"
	"time"

	"github.com/openvandra/keywire/go/internal/wirepb"
)

type retentionKey struct {
	kind    wirepb.RecordKind
	subject [32]byte
	signer  [32]byte
}

func retain(records []*record, g ownership, now time.Time) []*record {
	best := make(map[retentionKey]*record, len(records))
	// Of each signer's genesis-retires the two lowest ids are kept: one
	// stands for the signer's pins, two for its having signed more than
	// one, whatever else arrives.
	var retires map[[32]byte][2]*record
	for _, r := range records {
		kind := r.p.Kind
		if kind == wirepb.RecordKind_RECORD_KIND_GENESIS_RETIRE {
			if retires == nil {
				retires = make(map[[32]byte][2]*record)
			}
			retires[r.signer] = lowest2(retires[r.signer], r)
			continue
		}
		if g.removed[r.signer] && (kind == wirepb.RecordKind_RECORD_KIND_MEMBER || kind == wirepb.RecordKind_RECORD_KIND_NODE || kind == wirepb.RecordKind_RECORD_KIND_NETWORK || kind == wirepb.RecordKind_RECORD_KIND_SERVICE) {
			continue
		}
		if dropped(r, now) {
			continue
		}
		k := retentionKey{kind: kind}
		switch kind {
		case wirepb.RecordKind_RECORD_KIND_MEMBER, wirepb.RecordKind_RECORD_KIND_OWNER_ADD, wirepb.RecordKind_RECORD_KIND_SERVICE:
			k.signer = r.signer
			if kind == wirepb.RecordKind_RECORD_KIND_MEMBER {
				k.subject = [32]byte(r.p.SubjectNoiseKey)
			} else {
				k.subject = [32]byte(r.p.SubjectSigningKey)
			}
		case wirepb.RecordKind_RECORD_KIND_NODE, wirepb.RecordKind_RECORD_KIND_NETWORK:
			k.signer = r.signer
		case wirepb.RecordKind_RECORD_KIND_REVOKE:
			k.subject = [32]byte(r.p.SubjectNoiseKey)
		case wirepb.RecordKind_RECORD_KIND_OWNER_REMOVE:
			k.subject = [32]byte(r.p.SubjectSigningKey)
		}
		old := best[k]
		// Any owner-remove of a key does, as none is ever dropped by age. A
		// revoke is, counted from its seq: the latest is kept.
		lowest := kind == wirepb.RecordKind_RECORD_KIND_OWNER_REMOVE
		if old == nil || lowest && bytes.Compare(r.id[:], old.id[:]) < 0 || !lowest && higher(r, old, kind == wirepb.RecordKind_RECORD_KIND_MEMBER) {
			best[k] = r
		}
	}
	subjects := make(map[[32]byte]bool)
	serving := make(map[[32]byte]bool)
	for _, r := range best {
		switch r.p.Kind {
		case wirepb.RecordKind_RECORD_KIND_SERVICE:
			serving[[32]byte(r.p.SubjectSigningKey)] = true
			subjects[[32]byte(r.p.SubjectNoiseKey)] = true
		case wirepb.RecordKind_RECORD_KIND_MEMBER, wirepb.RecordKind_RECORD_KIND_OWNER_ADD:
			subjects[[32]byte(r.p.SubjectNoiseKey)] = true
		}
	}
	retained := make([]*record, 0, len(best)+2*len(retires))
	for _, pair := range retires {
		for _, r := range pair {
			if r != nil {
				retained = append(retained, r)
			}
		}
	}
	for k, r := range best {
		if k.kind == wirepb.RecordKind_RECORD_KIND_REVOKE && !fresh(r.p.Seq, now, RevokeRetention) && !subjects[k.subject] {
			continue
		}
		// A service's node record goes with the last record that names it.
		if k.kind == wirepb.RecordKind_RECORD_KIND_NODE && !g.ever[k.signer] && !serving[k.signer] {
			continue
		}
		retained = append(retained, r)
	}
	slices.SortFunc(retained, func(a, b *record) int { return bytes.Compare(a.id[:], b.id[:]) })
	return retained
}

// lowest2 adds r to the two lowest-id records of pair, lowest first.
func lowest2(pair [2]*record, r *record) [2]*record {
	switch {
	case pair[0] == nil || bytes.Compare(r.id[:], pair[0].id[:]) < 0:
		return [2]*record{r, pair[0]}
	case r.id == pair[0].id:
		return pair
	case pair[1] == nil || bytes.Compare(r.id[:], pair[1].id[:]) < 0:
		return [2]*record{pair[0], r}
	}
	return pair
}
