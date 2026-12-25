package groupnet

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"
	"sync/atomic"
	"time"

	keywire "github.com/openvandra/keywire/go"
	"github.com/openvandra/keywire/go/consensus/group"
)

const (
	batchRequest    byte = 1
	snapshotRequest byte = 2
	maxSnapshot          = 16 << 20
	deliverWait          = 10 * time.Second
	fetchWait            = 2 * time.Minute
	batchSlots           = 16
	snapshotSlots        = 16
)

var (
	errPeer  = errors.New("groupnet: unknown or ambiguous node")
	errFrame = errors.New("groupnet: invalid frame")
)

// Config identifies one group on a network. ID maps full NodeIDs to stable
// group node numbers. Others returns the current remote nodes of that network.
type Config struct {
	Service   byte
	Namespace string
	Self      keywire.NodeID
	ID        func(keywire.NodeID) uint64
	Others    func() []keywire.NodeID
	// Open opens the requested extension service to the given node.
	Open func(context.Context, keywire.NodeID, byte) (*keywire.Stream, error)
	Go   func(func())
}

// Transport carries a group's traffic on one caller-selected extension.
type Transport struct {
	ctx       context.Context
	cfg       Config
	namespace [32]byte
	sender    *sender
	node      atomic.Pointer[group.Node]
	slots     chan struct{}
	queued    chan struct{}
	snapshots chan struct{}
}

// New starts a transport whose lifetime is controlled by ctx.
func New(ctx context.Context, cfg Config) (*Transport, error) {
	if cfg.Service < keywire.FirstExtensionService || cfg.Namespace == "" || cfg.Self == (keywire.NodeID{}) || cfg.ID == nil || cfg.ID(cfg.Self) == 0 || cfg.Others == nil || cfg.Open == nil {
		return nil, errors.New("groupnet: invalid configuration")
	}
	if cfg.Go == nil {
		cfg.Go = func(work func()) { go work() }
	}
	transport := &Transport{
		ctx: ctx, cfg: cfg, namespace: sha256.Sum256([]byte(cfg.Namespace)),
		slots:     make(chan struct{}, batchSlots),
		queued:    make(chan struct{}, 4*batchSlots),
		snapshots: make(chan struct{}, snapshotSlots),
	}
	transport.sender = newSender(ctx, transport.deliver, cfg.Go)
	return transport, nil
}

// Bind enables incoming requests after the local group has started.
func (t *Transport) Bind(node *group.Node) error {
	if node == nil || node.ID() != t.cfg.ID(t.cfg.Self) || !t.node.CompareAndSwap(nil, node) {
		return errors.New("groupnet: invalid or duplicate binding")
	}
	return nil
}

// Extension registers the group's handler with the network.
func (t *Transport) Extension() keywire.Extension {
	return keywire.Extension{Service: t.cfg.Service, Serve: t.serve}
}

func (t *Transport) resolve(id uint64) (keywire.NodeID, bool) {
	var found keywire.NodeID
	if id == 0 || id == t.cfg.ID(t.cfg.Self) {
		return found, false
	}
	for _, node := range t.cfg.Others() {
		if t.cfg.ID(node) != id {
			continue
		}
		if found != (keywire.NodeID{}) || node == (keywire.NodeID{}) {
			return keywire.NodeID{}, false
		}
		found = node
	}
	return found, found != (keywire.NodeID{})
}

func (t *Transport) source(peer keywire.Peer) (uint64, bool) {
	if peer.Role != keywire.RoleOwner || peer.Node == (keywire.NodeID{}) {
		return 0, false
	}
	id := t.cfg.ID(peer.Node)
	node, ok := t.resolve(id)
	return id, ok && node == peer.Node
}

// Send queues one message without blocking the group's tick loop.
func (t *Transport) Send(to uint64, msg []byte) { t.sender.Send(to, msg) }

func (t *Transport) request(ctx context.Context, to uint64, kind byte, exchange func(*keywire.Stream) error) error {
	node, ok := t.resolve(to)
	if !ok {
		return errPeer
	}
	stream, err := t.cfg.Open(ctx, node, t.cfg.Service)
	if err != nil {
		return err
	}
	defer func() { _ = stream.Close() }()
	stop := context.AfterFunc(ctx, func() { stream.Reset(1) })
	defer stop()
	peer := stream.Peer()
	if id, ok := t.source(peer); !ok || id != to || peer.Node != node {
		return errPeer
	}
	if _, err := stream.Write(t.namespace[:]); err != nil {
		return err
	}
	if _, err := stream.Write([]byte{kind}); err != nil {
		return err
	}
	return exchange(stream)
}

func (t *Transport) deliver(ctx context.Context, to uint64, batch [][]byte) error {
	if !check(batch) {
		return errFrame
	}
	ctx, cancel := context.WithTimeout(ctx, deliverWait)
	defer cancel()
	return t.request(ctx, to, batchRequest, func(stream *keywire.Stream) error {
		if err := binary.Write(stream, binary.BigEndian, uint16(len(batch))); err != nil {
			return err
		}
		for _, msg := range batch {
			if err := binary.Write(stream, binary.BigEndian, uint32(len(msg))); err != nil {
				return err
			}
			if _, err := stream.Write(msg); err != nil {
				return err
			}
		}
		if err := stream.CloseWrite(); err != nil {
			return err
		}
		var ack [1]byte
		if _, err := io.ReadFull(stream, ack[:]); err != nil {
			return err
		}
		if ack[0] != batchRequest {
			return errFrame
		}
		return nil
	})
}

// Fetch retrieves a snapshot by digest. The group validates it before use.
func (t *Transport) Fetch(ctx context.Context, from uint64, digest [32]byte) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, fetchWait)
	defer cancel()
	stop := context.AfterFunc(t.ctx, cancel)
	defer stop()
	var body []byte
	err := t.request(ctx, from, snapshotRequest, func(stream *keywire.Stream) error {
		if _, err := stream.Write(digest[:]); err != nil {
			return err
		}
		if err := stream.CloseWrite(); err != nil {
			return err
		}
		var size uint32
		if err := binary.Read(stream, binary.BigEndian, &size); err != nil {
			return err
		}
		if size > maxSnapshot {
			return errFrame
		}
		body = make([]byte, size)
		_, err := io.ReadFull(stream, body)
		return err
	})
	if err != nil {
		return nil, err
	}
	return body, nil
}

func readBatch(reader io.Reader) ([][]byte, error) {
	var count uint16
	if err := binary.Read(reader, binary.BigEndian, &count); err != nil {
		return nil, err
	}
	if count == 0 || count > maxCount {
		return nil, errFrame
	}
	batch := make([][]byte, count)
	remaining := uint32(maxBatch)
	for index := range batch {
		var size uint32
		if err := binary.Read(reader, binary.BigEndian, &size); err != nil {
			return nil, err
		}
		if size == 0 || size > maxMessage || size > remaining {
			return nil, errFrame
		}
		remaining -= size
		batch[index] = make([]byte, size)
		if _, err := io.ReadFull(reader, batch[index]); err != nil {
			return nil, err
		}
	}
	if !atEnd(reader) {
		return nil, errFrame
	}
	return batch, nil
}

func atEnd(reader io.Reader) bool {
	var extra [1]byte
	_, err := io.ReadFull(reader, extra[:])
	return err == io.EOF
}

// admitBatch waits only within the original delivery deadline. Queued
// requests hold a stream but allocate no batch buffers.
func (t *Transport) admitBatch(deadline time.Time) bool {
	select {
	case t.slots <- struct{}{}:
		return true
	default:
	}
	select {
	case t.queued <- struct{}{}:
		defer func() { <-t.queued }()
	default:
		return false
	}
	wait := time.NewTimer(time.Until(deadline))
	defer wait.Stop()
	select {
	case t.slots <- struct{}{}:
		return true
	case <-t.ctx.Done():
		return false
	case <-wait.C:
		return false
	}
}

func (t *Transport) serve(conn *keywire.Conn, stream *keywire.Stream) {
	defer func() { _ = stream.Close() }()
	node := t.node.Load()
	if node == nil || t.ctx.Err() != nil {
		return
	}
	stop := context.AfterFunc(t.ctx, func() { stream.Reset(1) })
	defer stop()
	deadline := time.Now().Add(deliverWait)
	if err := stream.SetDeadline(deadline); err != nil {
		return
	}
	var header [33]byte
	if _, err := io.ReadFull(stream, header[:]); err != nil || [32]byte(header[:32]) != t.namespace {
		return
	}
	// Reject unauthorized streams before admission. Check again after the
	// read because the roster or group peers may change while it blocks.
	if _, ok := t.authenticated(conn); !ok {
		return
	}
	switch header[32] {
	case batchRequest:
		if !t.admitBatch(deadline) {
			return
		}
		defer func() { <-t.slots }()
		batch, err := readBatch(stream)
		if err != nil {
			return
		}
		from, ok := t.authenticated(conn)
		if !ok {
			return
		}
		for _, msg := range batch {
			node.Recv(from, msg)
		}
		_, _ = stream.Write([]byte{batchRequest})
	case snapshotRequest:
		if err := stream.SetDeadline(time.Now().Add(fetchWait)); err != nil {
			return
		}
		var digest [32]byte
		if _, err := io.ReadFull(stream, digest[:]); err != nil || !atEnd(stream) {
			return
		}
		from, ok := t.authenticated(conn)
		if !ok {
			return
		}
		// Hold the slot through the write, while the response is in memory.
		select {
		case t.snapshots <- struct{}{}:
			defer func() { <-t.snapshots }()
		default:
			return
		}
		body, ok := node.ServeSnapshot(from, digest)
		if !ok || len(body) > maxSnapshot {
			return
		}
		if err := binary.Write(stream, binary.BigEndian, uint32(len(body))); err != nil {
			return
		}
		_, _ = stream.Write(body)
	}
}

func (t *Transport) authenticated(conn *keywire.Conn) (uint64, bool) {
	_, remote, ok := conn.Admitted()
	if !ok || remote != keywire.RoleOwner {
		return 0, false
	}
	return t.source(conn.Peer())
}
