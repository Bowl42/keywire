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

func applyRosterSync(state *roster.State, records [][]byte, now time.Time) bool {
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
	// Earlier chunks may precede their signer's owner-add in a later chunk.
	rejected := apply(records)
	apply(rejected)
	return changed
}
