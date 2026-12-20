// Package raft is the shipped consensus plugin, on etcd's raft library.
// It carries no transport and no state machine of its own: messages go
// through the host, the kernel applies what is committed.
package raft

import (
	"encoding/binary"
	"errors"
	"slices"

	etcdraft "go.etcd.io/raft/v3"
	pb "go.etcd.io/raft/v3/raftpb"
	"google.golang.org/protobuf/proto"

	"github.com/Bowl42/keywire/go/consensus"
)

// Timing in ticks of 200 ms. Raft randomises the election timeout over
// [Election, 2*Election), so 10 gives 2–4 s. Quiet ticks after the last
// word from a leader are kept from raft, which moves that window later
// without widening it: a group that reaches its members only through a
// relay waits 10 + [20, 40) ticks, 6–10 s.
type Timing struct {
	Election  int
	Heartbeat int
	Quiet     int
}

// LAN is the timing for members that reach each other directly.
var LAN = Timing{Election: 10, Heartbeat: 1}

// Relayed is the timing for members that may reach each other only
// through a relay.
var Relayed = Timing{Election: 20, Heartbeat: 3, Quiet: 10}

// Plugin is one member's raft instance.
type Plugin struct {
	host   consensus.Host
	timing Timing
	// openFS opens the directory Start names; crash tests replace it.
	openFS func(dir string) fsys

	rn *etcdraft.RawNode
	// st is the log; it stays readable (Tail) after Stop.
	st *store
	// self is the raft ID drawn for this formation or join.
	self uint64
	// selfNode is this member's Node.
	selfNode uint64
	group    string
	// lead binds a leader this member heard only on a voter's word,
	// outside its configuration, to its Node, to answer it.
	lead struct{ raft, node uint64 }
	// appended is the last entry this member appended to its log.
	appended consensus.Proposed
	// delivered is the last index raft handed the kernel, or started
	// from: the kernel, ahead after a crash, compacts no further.
	delivered uint64
	// quiet counts the ticks since a leader last spoke, up to
	// timing.Quiet.
	quiet int
	// pendingConf is where this leader appended its last membership
	// change, in its term; it is forgotten when this member stops
	// leading, as another leader may overwrite the entry.
	pendingConf consensus.Proposed
	// reads holds the contexts of the read-index requests this leader
	// took in readsTerm and has not answered: raft keeps each until a
	// quorum answers a heartbeat, and expires none.
	reads     map[string]struct{}
	readsTerm uint64
}

// maxReads bounds the read-index requests a leader holds, its own and
// those its members forward: heartbeat answers lost while appends flow
// would otherwise grow raft's queue for as long as the term lasts.
const maxReads = 1024

// New returns a stopped plugin.
func New(host consensus.Host, timing Timing) *Plugin {
	return &Plugin{host: host, timing: timing, openFS: func(dir string) fsys { return osFS(dir) }}
}

var _ consensus.Plugin = (*Plugin)(nil)

// Start begins a configuration (first start or Force) or resumes the one
// in its directory's log.
func (p *Plugin) Start(s consensus.Start) error {
	if p.running() {
		return errors.New("consensus: already started")
	}
	st, ok, err := openStore(p.openFS(s.Dir))
	if err != nil {
		return err
	}
	p.st = st
	// A member asked to resume a log it does not hold lost the term and
	// vote it had: formatting one would let it vote again in a term it
	// voted in. So did one resuming a join, under the raft id the join
	// drew.
	if !ok && !s.Force {
		st.wal.close()
		return consensus.ErrLostState
	}
	if s.Force || !ok || s.Join != 0 && st.join != s.Join {
		if err := p.format(s); err != nil {
			st.wal.close()
			return err
		}
	}
	hs, _, err := st.InitialState()
	if err != nil {
		return err
	}
	// The kernel installs a snapshot before the log records it, so after
	// a crash between the two it may have applied past the log's commit:
	// raft starts at the commit and the kernel skips what it applied.
	first, _ := st.FirstIndex()
	applied := min(max(s.Applied, first-1), hs.GetCommit())
	self := st.self
	rn, err := etcdraft.NewRawNode(&etcdraft.Config{
		ID:                        self,
		ElectionTick:              p.timing.Election,
		HeartbeatTick:             p.timing.Heartbeat,
		Storage:                   st,
		Applied:                   applied,
		MaxSizePerMsg:             consensus.MaxMessageSize / 4,
		MaxInflightMsgs:           consensus.QueuePerPeer / 4,
		MaxUncommittedEntriesSize: 4 << 20,
		CheckQuorum:               true,
		PreVote:                   true,
		ReadOnlyOption:            etcdraft.ReadOnlySafe,
		StepDownOnRemoval:         true,
		Logger:                    quiet{},
	})
	if err != nil {
		st.wal.close()
		return err
	}
	p.rn, p.self, p.selfNode, p.group, p.delivered = rn, self, s.Self, s.Group, applied
	p.lead.raft, p.lead.node = 0, 0
	p.publish()
	return nil
}

// format discards the log and starts from the snapshot with exactly the
// members given, this Node under the raft id of this start.
func (p *Plugin) format(s consensus.Start) error {
	ref := s.Snapshot
	self := s.Join
	ref.Members = slices.Clone(s.Members)
	for i, m := range ref.Members {
		switch {
		case m.ID == s.Self && s.Join != 0:
			ref.Members[i].Raft = self
		case m.ID == s.Self:
			self = m.Raft
		case !consensus.ValidRaftID(m.Raft):
			return consensus.ErrNoRaftID
		}
	}
	if !consensus.ValidRaftID(self) {
		return consensus.ErrNoRaftID
	}
	ref.Epoch = s.Epoch
	if ref.Term == 0 && ref.Index > 0 {
		ref.Term = 1
	}
	st := etcdraft.NewMemoryStorage()
	cs := &pb.ConfState{}
	roles, nodes := map[uint64]consensus.Role{}, map[uint64]uint64{}
	for _, m := range ref.Members {
		id := m.Raft
		roles[id], nodes[id] = m.Role, m.ID
		if m.Role.Votes() {
			cs.Voters = append(cs.Voters, id)
		} else {
			cs.Learners = append(cs.Learners, id)
		}
	}
	snap := &pb.Snapshot{
		Data:     consensus.MarshalRef(ref),
		Metadata: &pb.SnapshotMetadata{Index: new(ref.Index), Term: new(ref.Term), ConfState: cs},
	}
	if err := st.ApplySnapshot(snap); err != nil {
		return err
	}
	// Term and vote belong to a raft id in an epoch. A join draws a new
	// raft id, and another epoch is another raft group; only a group
	// formed again in its own epoch keeps this Node's raft id, and then
	// its term never goes back, nor its vote in that term.
	hs := &pb.HardState{Term: new(ref.Term), Commit: new(ref.Index)}
	if p.st.MemoryStorage != nil && p.st.epoch == s.Epoch && p.st.self == self {
		if old, _, err := p.st.MemoryStorage.InitialState(); err == nil && old.GetTerm() >= ref.Term {
			hs.Term = new(old.GetTerm())
			if old.GetVote() != 0 {
				hs.Vote = new(old.GetVote())
			}
		}
	}
	if err := st.SetHardState(hs); err != nil {
		return err
	}
	m := meta{epoch: s.Epoch, join: s.Join, self: self, roles: roles, nodes: nodes, conf: cs, confIndex: ref.Index}
	if err := p.st.wal.checkpoint(st, m); err != nil {
		return err
	}
	p.st.MemoryStorage, p.st.meta = st, m
	return nil
}

// Stop drops everything not in the log, as a crash would.
func (p *Plugin) Stop() {
	if p.rn == nil {
		return
	}
	p.rn = nil
	p.st.wal.close()
}

func (p *Plugin) running() bool { return p.rn != nil }

func (p *Plugin) Tick() {
	if !p.running() {
		return
	}
	if p.quiet < p.timing.Quiet && p.rn.BasicStatus().RaftState != etcdraft.StateLeader {
		p.quiet++
		return
	}
	p.rn.Tick()
	p.process()
}

// Recv steps a message from the same plugin on another member. Messages
// of another epoch are ignored, and those the sender's role does not
// allow; a snapshot's blob is fetched before raft sees it, and installed
// only once raft accepts it.
func (p *Plugin) Recv(from uint64, msg []byte) {
	if !p.running() || len(msg) < 16 {
		return
	}
	ep := consensus.Epoch{N: binary.BigEndian.Uint64(msg), Node: binary.BigEndian.Uint64(msg[8:])}
	if ep != p.st.epoch {
		return
	}
	m := &pb.Message{}
	// A member speaks only for itself, to this member as its raft id
	// is now: a peer whose configuration still names this Node under an
	// id it held before is not answered.
	if proto.Unmarshal(msg[16:], m) != nil || m.GetTo() != p.self || !p.allowed(m, from) {
		return
	}
	if m.GetType() == pb.MsgReadIndex && (len(m.GetEntries()) != 1 || !p.takeRead(m.GetEntries()[0].GetData())) {
		return
	}
	if p.lostLog(m) {
		p.fail(consensus.ErrLostState)
		return
	}
	if m.GetType() == pb.MsgSnap {
		ref, err := consensus.UnmarshalRef(m.GetSnapshot().GetData())
		if err != nil || ref.Epoch != p.st.epoch || !matches(ref, m.GetSnapshot().GetMetadata()) || !p.keepsSelf(ref) {
			return
		}
		if p.host.Fetch(from, ref) != nil {
			return
		}
	}
	switch m.GetType() {
	case pb.MsgApp, pb.MsgHeartbeat, pb.MsgSnap:
		if m.GetTerm() >= p.rn.BasicStatus().GetTerm() {
			p.quiet = 0
		}
	}
	_ = p.rn.Step(m)
	p.process()
}

// Propose appends entry on the leader, which answers where; a follower
// forwards it and answers nothing. Calls come from one goroutine, so the
// last entry the leader appended is this one.
func (p *Plugin) Propose(entry []byte) (consensus.Proposed, error) {
	if !p.running() {
		return consensus.Proposed{}, consensus.ErrStopped
	}
	if len(entry) > consensus.MaxEntrySize {
		return consensus.Proposed{}, errors.New("consensus: entry over its bound")
	}
	leads := p.rn.BasicStatus().RaftState == etcdraft.StateLeader
	if err := p.rn.Propose(entry); err != nil {
		return consensus.Proposed{}, p.dropped(err)
	}
	p.process()
	if !leads {
		return consensus.Proposed{}, nil
	}
	return p.appended, nil
}

func (p *Plugin) dropped(err error) error {
	if errors.Is(err, etcdraft.ErrProposalDropped) {
		if p.rn.BasicStatus().Lead == etcdraft.None {
			return consensus.ErrNoQuorum
		}
		return consensus.ErrNotLeader
	}
	return err
}

func (p *Plugin) ReadIndex(ctx []byte) error {
	if !p.running() {
		return consensus.ErrStopped
	}
	if len(ctx) > consensus.MaxReadContext {
		return errors.New("consensus: read context over its bound")
	}
	if p.rn.BasicStatus().Lead == etcdraft.None {
		return consensus.ErrNoQuorum
	}
	if !p.takeRead(ctx) {
		return consensus.ErrBusy
	}
	p.rn.ReadIndex(ctx)
	p.process()
	return nil
}

// takeRead records the context of a read-index request a leader is to
// take. It refuses one past maxReads; one whose context it holds
// already, as raft would hold it twice and answer it twice; and one
// before it committed an entry in its term: raft holds those apart,
// past any term, until it does. Raft answers every request it holds
// until its term ends, when it drops them all, so a context is released
// by its answer or with the term. A follower forwards the request and
// holds nothing.
func (p *Plugin) takeRead(ctx []byte) bool {
	if len(ctx) > consensus.MaxReadContext {
		return false
	}
	bs := p.rn.BasicStatus()
	if bs.RaftState != etcdraft.StateLeader {
		return true
	}
	if bs.GetTerm() != p.readsTerm || p.reads == nil {
		p.reads, p.readsTerm = map[string]struct{}{}, bs.GetTerm()
	}
	if _, held := p.reads[string(ctx)]; held || len(p.reads) >= maxReads {
		return false
	}
	if t, err := p.st.Term(bs.GetCommit()); err != nil || t != bs.GetTerm() {
		return false
	}
	p.reads[string(ctx)] = struct{}{}
	return true
}

// answeredRead releases the context of a read-index request answered.
func (p *Plugin) answeredRead(ctx []byte) { delete(p.reads, string(ctx)) }

func (p *Plugin) Transfer(to uint64) error {
	if !p.running() {
		return consensus.ErrStopped
	}
	id, ok := p.raftID(to)
	if !ok {
		return errors.New("consensus: no such member")
	}
	p.rn.TransferLeader(id)
	p.process()
	return nil
}

// Compact records that the kernel's snapshot at ref.Index is durable and
// drops the log before it, rewriting the write-ahead log without it. The
// plugin fills in term and members.
func (p *Plugin) Compact(ref consensus.SnapshotRef) error {
	if !p.running() {
		return consensus.ErrStopped
	}
	st := p.st
	if p.joint() {
		// A snapshot names a configuration the kernel can check; the
		// joint one is left at the next entry.
		return consensus.ErrBusy
	}
	if ref.Index > p.delivered {
		// The kernel installed a snapshot the log did not record before
		// a crash: raft still hands out entries below it, and reads
		// them from the log.
		return consensus.ErrBusy
	}
	term, err := st.Term(ref.Index)
	if err != nil {
		return err
	}
	ref.Term, ref.Epoch, ref.Members = term, st.epoch, p.members()
	if _, err := st.CreateSnapshot(ref.Index, st.conf, consensus.MarshalRef(ref)); err != nil {
		return err
	}
	if err := st.Compact(ref.Index); err != nil {
		return err
	}
	if err := st.wal.checkpoint(st.MemoryStorage, st.meta); err != nil {
		p.fail(err)
		return err
	}
	return nil
}

// Members is the configuration last applied, with each member's role;
// in a joint configuration, both halves: an outgoing voter still votes,
// and a change has not happened until raft leaves the joint one.
func (p *Plugin) Members() []consensus.Member {
	if p.st == nil || p.st.conf == nil {
		return nil
	}
	return p.members()
}

func (p *Plugin) members() []consensus.Member {
	var ms []consensus.Member
	cs := p.st.conf
	for _, id := range slices.Concat(cs.GetVoters(), cs.GetVotersOutgoing(), cs.GetLearners(), cs.GetLearnersNext()) {
		if !slices.ContainsFunc(ms, func(m consensus.Member) bool { return m.Raft == id }) {
			ms = append(ms, consensus.Member{ID: p.st.nodes[id], Raft: id, Role: p.st.roles[id]})
		}
	}
	return ms
}

// lostLog reports a leader of this term or a later one committing past
// the end of this member's log: it lost entries it had acknowledged,
// and raft cannot go on from there.
func (p *Plugin) lostLog(m *pb.Message) bool {
	if m.GetType() != pb.MsgHeartbeat || m.GetTerm() < p.rn.BasicStatus().GetTerm() {
		return false
	}
	last, err := p.st.LastIndex()
	return err == nil && m.GetCommit() > last
}

// raftID is the raft id of the member that is Node node.
func (p *Plugin) raftID(node uint64) (uint64, bool) {
	for id, n := range p.st.nodes {
		if n == node {
			return id, true
		}
	}
	return 0, false
}

// node is the Node of raft id id: a member's, or the leader's heard on
// a voter's word.
func (p *Plugin) node(id uint64) uint64 {
	if n, ok := p.st.nodes[id]; ok {
		return n
	}
	if id != 0 && id == p.lead.raft {
		return p.lead.node
	}
	return 0
}

func (p *Plugin) Snapshot() consensus.SnapshotRef {
	if p.st == nil || p.st.MemoryStorage == nil {
		return consensus.SnapshotRef{}
	}
	snap, err := p.st.Snapshot()
	if err != nil {
		return consensus.SnapshotRef{}
	}
	ref, _ := consensus.UnmarshalRef(snap.GetData())
	return ref
}

// Tail pages through the entries held beyond from, committed or not.
func (p *Plugin) Tail(from uint64, limit int) ([]consensus.Entry, uint64) {
	if p.st == nil || p.st.MemoryStorage == nil {
		return nil, 0
	}
	st := p.st
	first, _ := st.FirstIndex()
	last, _ := st.LastIndex()
	lo := max(from+1, first)
	if lo > last {
		return nil, 0
	}
	hi := min(last+1, lo+uint64(limit))
	ents, err := st.Entries(lo, hi, consensus.MaxMessageSize)
	if err != nil {
		return nil, 0
	}
	out := make([]consensus.Entry, 0, len(ents))
	for _, e := range ents {
		if e.GetType() == pb.EntryNormal && len(e.GetData()) > 0 {
			out = append(out, consensus.Entry{Index: e.GetIndex(), Term: e.GetTerm(), Data: e.GetData()})
		}
	}
	next := uint64(0)
	if n := ents[len(ents)-1].GetIndex(); n < last {
		next = n
	}
	return out, next
}

func (p *Plugin) Status() consensus.Status {
	if !p.running() {
		if p.st == nil {
			return consensus.Status{}
		}
		return consensus.Status{Epoch: p.st.epoch, Raft: p.self, Role: p.st.roles[p.self], Conf: p.st.confIndex, Joint: p.joint()}
	}
	bs := p.rn.BasicStatus()
	return consensus.Status{
		Epoch:      p.st.epoch,
		Raft:       p.self,
		Term:       bs.GetTerm(),
		Leader:     p.node(bs.Lead),
		LeaderRaft: bs.Lead,
		Role:       p.st.roles[p.self],
		Leads:      bs.RaftState == etcdraft.StateLeader,
		Commit:     bs.GetCommit(),
		Conf:       p.st.confIndex,
		Joint:      p.joint(),
	}
}

func (p *Plugin) Progress() map[uint64]uint64 {
	out := map[uint64]uint64{}
	if !p.running() {
		return out
	}
	for id, pr := range p.rn.Status().Progress {
		if n := p.node(id); n != 0 {
			out[n] = pr.Match
		}
	}
	return out
}

func (p *Plugin) publish() { p.host.Status(p.Status()) }

// process drains Ready: make the snapshot, entries and hard state
// durable, then send, deliver committed entries and answer reads.
func (p *Plugin) process() {
	for p.running() && p.rn.HasReady() {
		rd := p.rn.Ready()
		st := p.st
		var recs []rec
		if !etcdraft.IsEmptySnap(rd.Snapshot) {
			var ok bool
			if recs, ok = p.install(rd.Snapshot); !ok {
				return
			}
		}
		recs = entryRecs(recs, rd.Entries)
		if !etcdraft.IsEmptyHardState(rd.HardState) {
			recs = append(recs, rec{recHard, mustMarshal(rd.HardState)})
		}
		if len(recs) > 0 {
			if err := st.wal.write(recs); err != nil {
				p.fail(err)
				return
			}
		}
		if !etcdraft.IsEmptySnap(rd.Snapshot) {
			_ = st.ApplySnapshot(rd.Snapshot)
		}
		_ = st.Append(rd.Entries)
		if n := len(rd.Entries); n > 0 {
			p.appended = consensus.Proposed{Index: rd.Entries[n-1].GetIndex(), Term: rd.Entries[n-1].GetTerm()}
		}
		if !etcdraft.IsEmptyHardState(rd.HardState) {
			_ = st.SetHardState(rd.HardState)
		}
		for _, m := range rd.Messages {
			if m.GetType() == pb.MsgReadIndexResp && len(m.GetEntries()) == 1 {
				p.answeredRead(m.GetEntries()[0].GetData())
			}
			p.send(m)
		}
		if !p.commit(rd.CommittedEntries) {
			return
		}
		for _, rs := range rd.ReadStates {
			p.answeredRead(rs.RequestCtx)
			p.host.ReadIndex(rs.RequestCtx, rs.Index)
		}
		if rd.SoftState != nil && rd.RaftState != etcdraft.StateLeader {
			p.pendingConf = consensus.Proposed{}
		}
		if rd.SoftState != nil || rd.HardState != nil {
			p.publish()
		}
		if p.rn == nil {
			return
		}
		p.rn.Advance(rd)
	}
}

// fail stops the plugin after its log could not be written, as a failed
// disk would, and tells the kernel: a failed sync is never retried.
func (p *Plugin) fail(err error) {
	p.Stop()
	p.host.Failed(err)
}

// install applies a snapshot raft accepted: the kernel's state first,
// then the records that put it in the log, which the caller writes with
// the rest of the Ready. A fetched blob that no longer installs stops
// the plugin, as a failed disk would.
func (p *Plugin) install(snap *pb.Snapshot) ([]rec, bool) {
	ref, err := consensus.UnmarshalRef(snap.GetData())
	if err == nil {
		err = p.host.Install(ref)
	}
	if err != nil {
		p.fail(err)
		return nil, false
	}
	m := meta{epoch: p.st.epoch, join: p.st.join, self: p.st.self, roles: map[uint64]consensus.Role{}, nodes: map[uint64]uint64{},
		conf: snap.GetMetadata().GetConfState(), confIndex: snap.GetMetadata().GetIndex()}
	for _, mem := range ref.Members {
		m.roles[mem.Raft], m.nodes[mem.Raft] = mem.Role, mem.ID
	}
	p.st.meta = m
	p.delivered = max(p.delivered, snap.GetMetadata().GetIndex())
	return []rec{{recSnap, mustMarshal(snap)}, {recConf, encodeConf(m)}, {recMeta, encodeMeta(m)}}, true
}

func (p *Plugin) send(m *pb.Message) {
	b, err := proto.Marshal(m)
	if err != nil {
		return
	}
	to := p.node(m.GetTo())
	if to == 0 {
		return
	}
	env := binary.BigEndian.AppendUint64(nil, p.st.epoch.N)
	env = binary.BigEndian.AppendUint64(env, p.st.epoch.Node)
	p.host.Send(to, append(env, b...))
	if m.GetType() == pb.MsgSnap {
		// Delivery is the host's; a snapshot the receiver could not
		// install is followed by a rejected append and sent again.
		p.rn.ReportSnapshot(m.GetTo(), etcdraft.SnapshotFinish)
	}
}

// commit delivers committed entries. A configuration change is applied
// once: one delivered again after a restart is already in the
// configuration the log kept. A change is made durable before the kernel
// sees its entry, so the kernel never applies past the configuration the
// log holds.
func (p *Plugin) commit(ents []*pb.Entry) bool {
	if len(ents) == 0 {
		return true
	}
	out := make([]consensus.Entry, 0, len(ents))
	changed := false
	for _, e := range ents {
		var data []byte
		switch e.GetType() {
		case pb.EntryNormal:
			data = e.GetData()
		case pb.EntryConfChangeV2, pb.EntryConfChange:
			if e.GetIndex() > p.st.confIndex {
				if err := p.applyConfChange(e); err != nil {
					p.fail(err)
					return false
				}
				p.st.confIndex, changed = e.GetIndex(), true
			}
		}
		out = append(out, consensus.Entry{Index: e.GetIndex(), Term: e.GetTerm(), Data: data})
	}
	if changed {
		if err := p.st.wal.write([]rec{{recConf, encodeConf(p.st.meta)}, {recMeta, encodeMeta(p.st.meta)}}); err != nil {
			p.fail(err)
			return false
		}
	}
	p.delivered = max(p.delivered, ents[len(ents)-1].GetIndex())
	p.host.Committed(out)
	return p.running()
}

// applyConfChange applies a committed configuration change, which names
// the role and Node of each member it adds and preserves existing raft
// id bindings and this member's own pair: one that does not, written by
// no leader of this plugin, stops it before raft applies or persists it.
func (p *Plugin) applyConfChange(e *pb.Entry) error {
	cc := &pb.ConfChangeV2{}
	if e.GetType() != pb.EntryConfChangeV2 || proto.Unmarshal(e.GetData(), cc) != nil {
		return errChangeContext
	}
	if err := p.validateConfChange(cc); err != nil {
		return err
	}
	p.st.conf = p.rn.ApplyConfChange(cc)
	p.applyRoles(cc)
	return nil
}
