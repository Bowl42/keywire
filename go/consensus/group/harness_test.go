package group

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"testing"
	"time"

	"github.com/openvandra/keywire/go/consensus"
	"github.com/openvandra/keywire/go/consensus/raft"
)

// net is a Network of Nodes on one simulated clock that counts while a
// machine sleeps. Machines can be down, asleep or on either side of a
// partition; messages to them or across it are lost.
type net struct {
	t      *testing.T
	now    time.Duration
	ids    []uint64
	nodes  map[uint64]*Node
	cfgs   map[uint64]Config
	down   map[uint64]bool
	asleep map[uint64]bool
	side   map[uint64]int
	queues map[[2]uint64][][]byte
	// dropped counts messages lost to a full queue; drop, if set, loses
	// others.
	dropped int
	drop    func(from, to uint64, msg []byte) bool
	// largest is the largest message sent.
	largest int
}

// testNetwork is the Network every test Node is of.
const testNetwork = "network"

const (
	nodeA   uint64 = 1
	nodeB   uint64 = 2
	witness uint64 = 3
	laptop  uint64 = 4
)

type endpoint struct {
	n    *net
	self uint64
}

func (e endpoint) Send(to uint64, msg []byte) {
	n := e.n
	n.largest = max(n.largest, len(msg))
	if len(msg) > consensus.MaxMessageSize+1 {
		n.t.Fatalf("a message of %d bytes", len(msg))
	}
	k := [2]uint64{e.self, to}
	if len(n.queues[k]) >= consensus.QueuePerPeer {
		n.dropped++
		return
	}
	n.queues[k] = append(n.queues[k], msg)
}

func (e endpoint) Fetch(_ context.Context, from uint64, d [32]byte) ([]byte, error) {
	if !e.n.reach(e.self, from) {
		return nil, errors.New("unreachable")
	}
	b, ok := e.n.nodes[from].ServeSnapshot(e.self, d)
	if !ok {
		return nil, errors.New("no such snapshot")
	}
	return b, nil
}

func (n *net) Now() time.Duration { return n.now }

func newNet(t *testing.T, ids ...uint64) *net {
	n := &net{t: t, nodes: map[uint64]*Node{}, cfgs: map[uint64]Config{}, down: map[uint64]bool{},
		asleep: map[uint64]bool{}, side: map[uint64]int{}, queues: map[[2]uint64][][]byte{}}
	for _, id := range ids {
		n.add(id)
	}
	return n
}

// add makes a Node that is not yet a member.
func (n *net) add(id uint64) *Node {
	n.t.Helper()
	cfg := Config{Self: id, Network: testNetwork, Dir: n.t.TempDir(), Store: &memStore{}, Transport: endpoint{n, id}, Clock: n,
		Plugin: func(h consensus.Host) consensus.Plugin { return raft.New(h, raft.LAN) },
		Go:     func(f func()) { f() }}
	node, err := New(context.Background(), cfg)
	if err != nil {
		n.t.Fatal(err)
	}
	n.t.Cleanup(node.Stop)
	n.ids, n.nodes[id], n.cfgs[id] = append(n.ids, id), node, cfg
	slices.Sort(n.ids)
	return node
}

// form starts a group of members, the first one's epoch. Each Node is
// given the raft id the list names as the one it drew to form under,
// so the tests know them.
func (n *net) form(members ...consensus.Member) {
	n.t.Helper()
	for _, m := range members {
		if err := n.nodes[m.ID].keepFormRaftID(m.Raft); err != nil {
			n.t.Fatal(err)
		}
		if err := n.nodes[m.ID].Form(context.Background(), consensus.Epoch{N: 1, Node: members[0].ID}, members); err != nil {
			n.t.Fatal(err)
		}
	}
}

// formAlone forms a group of node alone, under the raft id it draws.
func formAlone(node *Node, epoch consensus.Epoch) error {
	id, err := node.FormRaftID()
	if err != nil {
		return err
	}
	return node.Form(context.Background(), epoch, []consensus.Member{{ID: node.ID(), Raft: id, Role: consensus.Voter}})
}

func voter(id uint64) consensus.Member {
	return consensus.Member{ID: id, Raft: id, Role: consensus.Voter}
}

func member(id uint64, r consensus.Role) consensus.Member {
	return consensus.Member{ID: id, Raft: id, Role: r}
}

// roles is a configuration as voter and member write it: each Node's
// role, under its own id in place of the raft id it holds.
func roles(ms []consensus.Member) []consensus.Member {
	out := slices.Clone(ms)
	for i := range out {
		out[i].Raft = out[i].ID
	}
	return out
}

// threeMembers is two Nodes and a witness, plus a laptop as learner when
// asked, led by a Node voter: a witness elected first hands over, and
// proposals forwarded during that transfer are dropped.
func threeMembers(t *testing.T, withLaptop bool) *net {
	ms := []consensus.Member{voter(nodeA), voter(nodeB), member(witness, consensus.Witness)}
	ids := []uint64{nodeA, nodeB, witness}
	if withLaptop {
		ms, ids = append(ms, member(laptop, consensus.Learner)), append(ids, laptop)
	}
	n := newNet(t, ids...)
	n.form(ms...)
	n.until(time.Minute, "a Node voter leads", func() bool { l := n.ready(); return l != nil && l.cfg.Self != witness })
	return n
}

func (n *net) up(id uint64) bool { return !n.down[id] && !n.asleep[id] }

func (n *net) reach(a, b uint64) bool { return n.up(a) && n.up(b) && n.side[a] == n.side[b] }

func (n *net) deliver() {
	for range 100 {
		if len(n.queues) == 0 {
			return
		}
		qs := n.queues
		n.queues = map[[2]uint64][][]byte{}
		keys := slices.SortedFunc(maps.Keys(qs), func(a, b [2]uint64) int {
			if a[0] != b[0] {
				return int(a[0]) - int(b[0])
			}
			return int(a[1]) - int(b[1])
		})
		for _, k := range keys {
			if !n.reach(k[0], k[1]) {
				continue
			}
			for _, m := range qs[k] {
				if n.drop == nil || !n.drop(k[0], k[1], m) {
					n.nodes[k[1]].Recv(k[0], m)
				}
			}
		}
	}
}

func (n *net) step() {
	n.now += Tick
	for _, id := range n.ids {
		if n.up(id) {
			n.nodes[id].Tick()
		}
	}
	n.deliver()
}

func (n *net) run(d time.Duration) {
	for end := n.now + d; n.now < end; {
		n.step()
	}
}

// until steps until cond holds, failing the test after d.
func (n *net) until(d time.Duration, what string, cond func() bool) {
	n.t.Helper()
	for end := n.now + d; n.now < end; n.step() {
		if cond() {
			return
		}
	}
	if !cond() {
		n.t.Fatalf("after %v: %s", d, what)
	}
}

// ready is the ready leader of the latest term among the Nodes up, if
// any: one cut off may still believe it leads an older term.
func (n *net) ready() *Node {
	var l *Node
	for _, id := range n.ids {
		if n.up(id) && n.nodes[id].Ready() && (l == nil || n.nodes[id].Status().Term > l.Status().Term) {
			l = n.nodes[id]
		}
	}
	return l
}

func (n *net) leader() *Node {
	n.t.Helper()
	n.until(30*time.Second, "no leader", func() bool { return n.ready() != nil })
	return n.ready()
}

// partition puts ids on one side, the rest on the other.
func (n *net) partition(ids ...uint64) {
	clear(n.side)
	for _, id := range ids {
		n.side[id] = 1
	}
}

func (n *net) heal() { clear(n.side) }

func (n *net) crash(id uint64) {
	n.down[id] = true
	n.nodes[id].Stop()
}

// restart loads the Node again from its store and its plugin's log.
func (n *net) restart(id uint64) {
	n.t.Helper()
	delete(n.down, id)
	node, err := New(context.Background(), n.cfgs[id])
	if err != nil {
		n.t.Fatal(err)
	}
	n.t.Cleanup(node.Stop)
	n.nodes[id] = node
	if err := node.Start(); err != nil {
		n.t.Fatal(err)
	}
}

func (n *net) sleep(id uint64) { n.asleep[id] = true }
func (n *net) wake(id uint64)  { delete(n.asleep, id) }

var opSeq int

func nextOp() string { opSeq++; return fmt.Sprint("op-", opSeq) }

// write submits c through Node id under one op, re-sending it as a
// client does when a leader changed, and answers what applying it
// produced; ErrExpired if nothing applied within 10 s.
func (n *net) write(id uint64, c testCommand) (testResult, error) {
	n.t.Helper()
	p := testProposal{Op: nextOp(), Principal: "person", At: int64(n.now / time.Millisecond), Command: c}
	for end := n.now + 10*time.Second; n.now < end; {
		w, err := n.nodes[id].Submit(p.Encode())
		for next := n.now + 2*time.Second; err == nil && n.now < next && !done(w); {
			n.step()
		}
		if err == nil && done(w) {
			if res, err := w.Result(); err == nil || !errors.Is(err, ErrUnavailable) {
				return decodeResult(res), nil
			}
		}
		if err != nil && !errors.Is(err, ErrUnavailable) {
			return testResult{}, err
		}
		if err != nil {
			n.step()
		}
	}
	return testResult{}, ErrExpired
}

func done(w *Pending) bool {
	select {
	case <-w.Done():
		return true
	default:
		return false
	}
}

func put(key, value string) testCommand {
	return testCommand{Kind: "put", Key: key, Value: []byte(value)}
}

func (n *net) mustPut(id uint64, key, value string) testResult {
	n.t.Helper()
	e := testRead(n.nodes[id], key)
	c := put(key, value)
	c.IfRevision = e.Revision
	r, err := n.write(id, c)
	if err != nil || r.Code != "ok" {
		n.t.Fatalf("put %s through %d: %+v %v", key, id, r, err)
	}
	return r
}

func (n *net) value(id uint64, key string) string {
	e := testRead(n.nodes[id], key)
	return string(e.Value)
}

func (n *net) term() uint64 {
	t := uint64(0)
	for _, id := range n.ids {
		t = max(t, n.nodes[id].Status().Term)
	}
	return t
}

// lead moves leadership to id, asking again as a person would while it
// lags.
func (n *net) lead(id uint64) {
	n.t.Helper()
	n.until(30*time.Second, "transfer", func() bool {
		l := n.ready()
		if l != nil && l.cfg.Self != id && n.now%(2*time.Second) == 0 {
			_ = l.Transfer(id)
		}
		return l != nil && l.cfg.Self == id
	})
}

// joining gives each Node a change adds the raft id its join drew, as
// the person adding it reads it from that Node.
func (n *net) joining(cs ...consensus.Change) []consensus.Change {
	for i, c := range cs {
		if node, ok := n.nodes[c.Node]; ok && !c.Remove && c.Raft == 0 {
			cs[i].Raft = node.Status().Raft
		}
	}
	return cs
}

// changed makes a membership change through the ready leader and waits
// until it has applied.
func (n *net) changed(cs ...consensus.Change) {
	n.t.Helper()
	c, err := n.ready().ChangeMembers(n.joining(cs...)...)
	if err != nil {
		n.t.Fatal(err)
	}
	n.until(time.Minute, "the change applies", func() bool { return isDone(c.Done()) })
	if c.Err() != nil {
		n.t.Fatal(c.Err())
	}
}

func isDone(c <-chan struct{}) bool {
	select {
	case <-c:
		return true
	default:
		return false
	}
}
