package roster

import (
	"bytes"
	"slices"
	"time"

	"github.com/Bowl42/keywire/go/internal/wirepb"
)

type retentionKey struct {
	kind    wirepb.RecordKind
	subject [32]byte
	signer  [32]byte
}

func retain(records []*record, g ownership, now time.Time) []*record {
	best := make(map[retentionKey]*record, len(records))
	var root [32]byte
	if g.genesis != nil {
		root = g.genesis.signer
	}
	for _, r := range records {
		kind := r.p.Kind
		if !g.ever[r.signer] {
			continue
		}
		if g.removed[r.signer] && (kind == wirepb.RecordKind_RECORD_KIND_MEMBER || kind == wirepb.RecordKind_RECORD_KIND_NODE || kind == wirepb.RecordKind_RECORD_KIND_NETWORK || (kind == wirepb.RecordKind_RECORD_KIND_GENESIS_RETIRE && r != g.retire)) {
			continue
		}
		// Drop unpinned owner-adds and owner-removes signed by a retired genesis
		// key so a compromised genesis key cannot fill the roster or remove
		// remaining owners.
		if g.retire != nil && r.signer == root {
			if kind == wirepb.RecordKind_RECORD_KIND_OWNER_ADD && r.id != g.genesis.id && !g.pinned[r.id] {
				continue
			}
			if kind == wirepb.RecordKind_RECORD_KIND_OWNER_REMOVE {
				continue
			}
		}
		if kind == wirepb.RecordKind_RECORD_KIND_MEMBER && tooOld(r.p.ExpiresMs, now) {
			continue
		}
		k := retentionKey{kind: kind}
		switch kind {
		case wirepb.RecordKind_RECORD_KIND_MEMBER, wirepb.RecordKind_RECORD_KIND_OWNER_ADD:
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
		case wirepb.RecordKind_RECORD_KIND_GENESIS_RETIRE:
			// Key by signer (bounded by MaxOwners) so an invalid retire from
			// another signer cannot evict a valid retire record.
			k.signer = r.signer
		}
		old := best[k]
		lowest := kind == wirepb.RecordKind_RECORD_KIND_REVOKE || kind == wirepb.RecordKind_RECORD_KIND_OWNER_REMOVE || kind == wirepb.RecordKind_RECORD_KIND_GENESIS_RETIRE
		if old == nil || lowest && bytes.Compare(r.id[:], old.id[:]) < 0 || !lowest && higher(r, old, kind == wirepb.RecordKind_RECORD_KIND_MEMBER) {
			best[k] = r
		}
	}
	subjects := make(map[[32]byte]bool)
	for _, r := range best {
		if r.p.Kind == wirepb.RecordKind_RECORD_KIND_MEMBER || r.p.Kind == wirepb.RecordKind_RECORD_KIND_OWNER_ADD {
			subjects[[32]byte(r.p.SubjectNoiseKey)] = true
		}
	}
	retained := make([]*record, 0, len(best))
	for k, r := range best {
		if k.kind == wirepb.RecordKind_RECORD_KIND_REVOKE && !fresh(r.p.Seq, now, RevokeRetention) && !subjects[k.subject] {
			continue
		}
		retained = append(retained, r)
	}
	slices.SortFunc(retained, func(a, b *record) int { return bytes.Compare(a.id[:], b.id[:]) })
	return retained
}
