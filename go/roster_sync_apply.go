package keywire

import (
	"time"

	"github.com/openvandra/keywire/go/internal/roster"
)

func (r *Roster) applySyncRecords(records [][]byte) error {
	r.mu.Lock()
	next := *r.state
	changed := applyRosterSync(&next, records, r.now())
	var err error
	if changed {
		err = r.store.Save(next.Records())
		if err == nil {
			r.state = &next
		}
	}
	watchers := r.notifications(changed && err == nil)
	r.mu.Unlock()
	for _, notify := range watchers {
		notify()
	}
	return err
}

// applyRosterSync merges the records of one transfer, at most as many as a
// roster holds, together: an owner's removal comes with a copy of each grant
// it carries over, and the copies may fit only as the removal drops the
// grants themselves. If they pass a limit so, it takes those chunks that fit,
// each part of roster.MergeOrder apart.
func applyRosterSync(state *roster.State, records [][]byte, now time.Time) bool {
	if result, err := state.ApplyWhole(records, now); err == nil {
		return result.Changed
	}
	changed := false
	apply := func(records [][]byte) [][]byte {
		var rejected [][]byte
		for start := 0; start < len(records); start += roster.MaxBatch {
			batch := records[start:min(start+roster.MaxBatch, len(records))]
			// Capacity failures also appear in Results; retry them with other rejections.
			result, _ := state.Apply(batch, now)
			changed = changed || result.Changed
			for i, input := range result.Results {
				if !input.Accepted {
					rejected = append(rejected, batch[i])
				}
			}
		}
		return rejected
	}
	parts := roster.MergeOrder(records)
	// Earlier chunks may precede their signer's owner-add in a later chunk,
	// and lack the room an owner-remove makes.
	for range 2 {
		for i := range parts {
			parts[i] = apply(parts[i])
		}
	}
	return changed
}
