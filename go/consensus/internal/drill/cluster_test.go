package drill

import (
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/openvandra/keywire/go/consensus"
)

const tick = 200 * time.Millisecond

// cluster runs synthetic Nodes in one goroutine over a simulated network:
// bounded queues per link, partitions, crashed and sleeping machines, and
// one clock that keeps counting while a machine sleeps.
type cluster struct {
	t      *testing.T
	nodes  map[uint64]*Node
	ids    []uint64
	down   map[uint64]bool
	asleep map[uint64]bool
	side   map[uint64]int
	queues map[[2]uint64][][]byte
	now    time.Duration

	dropped, oversized int
	maxMessage         int
	// drop, when set, loses the messages it matches.
	drop func(from, to uint64, msg []byte) bool
}

// Synthetic Node ids.
const (
	nodeA   uint64 = 1
	nodeB   uint64 = 2
	witness uint64 = 3
	laptop  uint64 = 4
)

func newCluster(t *testing.T, members ...consensus.Member) *cluster {
	t.Helper()
	c := &cluster{
		t: t, nodes: map[uint64]*Node{}, down: map[uint64]bool{}, asleep: map[uint64]bool{},
		side: map[uint64]int{}, queues: map[[2]uint64][][]byte{},
	}
	for _, m := range members {
		c.nodes[m.ID] = NewNode(m.ID, c, t.TempDir())
		t.Cleanup(c.nodes[m.ID].Crash)
		c.ids = append(c.ids, m.ID)
	}
	slices.Sort(c.ids)
	for _, id := range c.ids {
		if err := c.nodes[id].Form(consensus.Epoch{N: 1, Node: members[0].ID}, members); err != nil {
			t.Fatal(err)
		}
	}
	return c
}

// threeMembers is two Nodes and a witness, plus a laptop as learner when
// asked.
func threeMembers(t *testing.T, withLaptop bool) *cluster {
	ms := []consensus.Member{{ID: nodeA, Raft: nodeA, Role: consensus.Voter}, {ID: nodeB, Raft: nodeB, Role: consensus.Voter}, {ID: witness, Raft: witness, Role: consensus.Witness}}
	if withLaptop {
		ms = append(ms, consensus.Member{ID: laptop, Raft: laptop, Role: consensus.Learner})
	}
	c := newCluster(t, ms...)
	c.electAny()
	return c
}

func (c *cluster) Now() time.Duration { return c.now }

func (c *cluster) up(id uint64) bool { return !c.down[id] && !c.asleep[id] }

func (c *cluster) linked(a, b uint64) bool { return c.side[a] == c.side[b] }

func (c *cluster) Reachable(from uint64) []*Node {
	var out []*Node
	for _, id := range c.ids {
		if id != from && c.up(from) && c.up(id) && c.linked(from, id) {
			out = append(out, c.nodes[id])
		}
	}
	return out
}

func (c *cluster) Send(from, to uint64, msg []byte) {
	if len(msg) > consensus.MaxMessageSize {
		c.oversized++
		return
	}
	c.maxMessage = max(c.maxMessage, len(msg))
	k := [2]uint64{from, to}
	if len(c.queues[k]) >= consensus.QueuePerPeer {
		c.dropped++
		return
	}
	c.queues[k] = append(c.queues[k], msg)
}

// deliver empties every queue: messages on a cut link or to a machine
// that is not up are lost.
func (c *cluster) deliver() {
	for range 100 {
		if len(c.queues) == 0 {
			return
		}
		qs := c.queues
		c.queues = map[[2]uint64][][]byte{}
		keys := mapKeys(qs)
		slices.SortFunc(keys, func(a, b [2]uint64) int {
			if a[0] != b[0] {
				return int(a[0]) - int(b[0])
			}
			return int(a[1]) - int(b[1])
		})
		for _, k := range keys {
			if !c.up(k[0]) || !c.up(k[1]) || !c.linked(k[0], k[1]) {
				continue
			}
			for _, m := range qs[k] {
				if c.drop != nil && c.drop(k[0], k[1], m) {
					continue
				}
				c.nodes[k[1]].cons.Recv(k[0], m)
			}
		}
	}
}

func (c *cluster) step() {
	c.now += tick
	for _, id := range c.ids {
		if c.up(id) {
			c.nodes[id].Tick()
		}
	}
	c.deliver()
}

func (c *cluster) run(d time.Duration) {
	for end := c.now + d; c.now < end; {
		c.step()
	}
}

// until steps until cond holds or fails the test after d.
func (c *cluster) until(d time.Duration, what string, cond func() bool) {
	c.t.Helper()
	for end := c.now + d; c.now < end; {
		if cond() {
			return
		}
		c.step()
	}
	if !cond() {
		c.t.Fatalf("after %v: %s", d, what)
	}
}

func (c *cluster) leader() *Node {
	for _, id := range c.ids {
		if n := c.nodes[id]; c.up(id) && n.Ready() {
			return n
		}
	}
	return nil
}

func (c *cluster) electAny() *Node {
	c.t.Helper()
	c.until(30*time.Second, "no leader", func() bool { return c.leader() != nil })
	return c.leader()
}

// partition puts the given Nodes on side 1, the rest on side 0.
func (c *cluster) partition(ids ...uint64) {
	clear(c.side)
	for _, id := range ids {
		c.side[id] = 1
	}
}

func (c *cluster) heal() { clear(c.side) }

func (c *cluster) crash(id uint64) { c.down[id] = true; c.nodes[id].Crash() }

func (c *cluster) restart(id uint64) {
	c.t.Helper()
	delete(c.down, id)
	if err := c.nodes[id].Restart(); err != nil {
		c.t.Fatal(err)
	}
}

func (c *cluster) sleep(id uint64) { c.asleep[id] = true }

func (c *cluster) wake(id uint64) { delete(c.asleep, id); c.nodes[id].Woke() }

var opSeq int

func nextOp(prefix string) string { opSeq++; return fmt.Sprintf("%s-%d", prefix, opSeq) }

// write submits through Node id and waits for the applied result; it
// returns ErrNoQuorum when nothing is applied within 10 s.
func (c *cluster) write(id uint64, cmd Command) (Result, error) {
	c.t.Helper()
	if cmd.Op == "" {
		cmd.Op = nextOp(cmd.Kind)
	}
	// A client re-sends under the same op until applied: a proposal
	// forwarded to a leader that just lost office is dropped silently.
	for end := c.now + 10*time.Second; c.now < end; {
		p, err := c.nodes[id].Write(cmd)
		for next := c.now + 2*time.Second; err == nil && !p.Done && c.now < next; {
			c.step()
		}
		if err == nil && p.Done && p.Err == nil {
			return p.Result, nil
		}
		if err != nil {
			c.step()
		}
	}
	return Result{}, consensus.ErrNoQuorum
}

func (c *cluster) put(id uint64, key, value string) (Result, error) {
	c.t.Helper()
	return c.write(id, Command{Kind: KindPut, Key: key, Value: value})
}

func (c *cluster) mustPut(id uint64, key, value string) Result {
	c.t.Helper()
	r, err := c.put(id, key, value)
	if err != nil || r.Code != OK {
		c.t.Fatalf("put %s on %d: %v %v", key, id, r.Code, err)
	}
	return r
}

func (c *cluster) value(id uint64, key string) string { return c.nodes[id].doc.Items[key].Value }

func (c *cluster) term() uint64 {
	t := uint64(0)
	for _, id := range c.ids {
		t = max(t, c.nodes[id].Consensus().Term)
	}
	return t
}

// lead moves leadership to id.
func (c *cluster) lead(id uint64) {
	c.t.Helper()
	// A transfer to a member that lags is abandoned after an election
	// timeout; a person (or the CLI) asks again.
	c.until(30*time.Second, "transfer", func() bool {
		l := c.leader()
		if l != nil && l.ID != id && c.now%(2*time.Second) == 0 {
			_ = l.cons.Transfer(id)
		}
		return l != nil && l.ID == id
	})
}

// skip lets time pass with every machine idle: no ticks, no messages.
func (c *cluster) skip(d time.Duration) { c.now += d }

func (c *cluster) grant(id uint64, perm, risk string, after map[string]uint64) {
	c.t.Helper()
	r, err := c.write(id, Command{Kind: KindGrant, Grant: &Grant{Target: "sticky", Gen: 1, Perm: perm, Risk: risk, After: after}})
	if err != nil || r.Code != OK {
		c.t.Fatalf("grant %s: %v %v", perm, r.Code, err)
	}
}

func member(id uint64, r consensus.Role) consensus.Member {
	return consensus.Member{ID: id, Raft: id, Role: r}
}
