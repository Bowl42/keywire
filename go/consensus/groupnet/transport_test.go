package groupnet

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	keywire "github.com/openvandra/keywire/go"
	"github.com/openvandra/keywire/go/consensus"
	"github.com/openvandra/keywire/go/consensus/group"
	"github.com/openvandra/keywire/go/nodekit"
)

type emptyStore struct{ group.Store }

func (emptyStore) Load(context.Context) (group.Machine, error) { return nil, nil }

type recorder struct {
	consensus.Plugin
	received         chan uint64
	membershipChecks atomic.Int32
}

func (r *recorder) Members() []consensus.Member {
	r.membershipChecks.Add(1)
	return nil
}

func (r *recorder) Recv(from uint64, _ []byte) { r.received <- from }
func (r *recorder) Stop()                      {}

func TestAuthenticatedSender(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), deliverWait)
	defer cancel()
	host, err := nodekit.Open(nodekit.MemoryIdentity(), keywire.MemoryRosterStore(), nodekit.Self{Name: "host"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	remote, err := nodekit.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	self, ok := host.Roster.NodeOf(host.Identity.Keypair.Public)
	if !ok {
		t.Fatal("missing host")
	}
	other := keywire.NodeID{2}
	device, err := nodekit.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	if err := host.Roster.Grant(host.Identity.Signer(), keywire.Grant{Kind: keywire.GrantMember, Noise: device.Keypair.Public, Name: "device", Expires: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	if err := host.Roster.Grant(host.Identity.Signer(), keywire.Grant{Kind: keywire.GrantOwnerAdd, Signing: remote.Signer().Public(), Noise: remote.Keypair.Public, Node: other, Name: "peer"}); err != nil {
		t.Fatal(err)
	}
	id := func(node keywire.NodeID) uint64 {
		if node == self {
			return 1
		}
		return uint64(node[0])
	}
	var memberStreams atomic.Int32
	openNetwork := func(identity nodekit.Identity, local, peer keywire.NodeID) (*keywire.Network, *Transport) {
		t.Helper()
		var network *keywire.Network
		transport, err := New(ctx, Config{Service: keywire.FirstExtensionService, Namespace: "group-test", Self: local, ID: id,
			Others: func() []keywire.NodeID { return []keywire.NodeID{peer} },
			Open: func(ctx context.Context, node keywire.NodeID, service byte) (*keywire.Stream, error) {
				owner, ok := host.Roster.Owner(node)
				if !ok {
					return nil, errPeer
				}
				return network.OpenExtensionStream(ctx, owner.NoiseKey, service)
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		cfg := host.Config()
		cfg.App, cfg.Passive = "group-test", true
		cfg.Keypair, cfg.Signer = identity.Keypair, identity.Signer()
		ext := transport.Extension()
		if local == self {
			serve := ext.Serve
			ext.Serve = func(conn *keywire.Conn, stream *keywire.Stream) {
				if conn.Peer().Role == keywire.RoleMember {
					memberStreams.Add(1)
				}
				serve(conn, stream)
			}
		}
		cfg.Extensions = []keywire.Extension{ext}
		network, err = keywire.New(cfg)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = network.Close() })
		return network, transport
	}
	server, receiver := openNetwork(host.Identity, self, other)
	plugin := &recorder{received: make(chan uint64, 1)}
	node, err := group.New(ctx, group.Config{Self: 1, Dir: t.TempDir(), Store: emptyStore{}, Transport: receiver, Clock: group.SystemClock(), Plugin: func(consensus.Host) consensus.Plugin { return plugin }})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(node.Stop)
	endpoint := httptest.NewServer(server)
	defer endpoint.Close()
	client, outbound := openNetwork(remote, other, self)
	if err := client.Connect(ctx, "ws"+strings.TrimPrefix(endpoint.URL, "http"), host.Identity.Keypair.Public); err != nil {
		t.Fatal(err)
	}
	batch := [][]byte{{1, 99}}
	if err := outbound.deliver(ctx, 1, batch); err == nil {
		t.Fatal("accepted a batch before Bind")
	}
	if err := receiver.Bind(node); err != nil {
		t.Fatal(err)
	}
	wrong := outbound.cfg
	wrong.Namespace = "another-group"
	otherGroup, err := New(ctx, wrong)
	if err != nil {
		t.Fatal(err)
	}
	if err := otherGroup.deliver(ctx, 1, batch); err == nil || len(plugin.received) != 0 {
		t.Fatal("accepted a batch for another namespace")
	}
	member, memberTransport := openNetwork(device, keywire.NodeID{3}, self)
	if err := member.Connect(ctx, "ws"+strings.TrimPrefix(endpoint.URL, "http"), host.Identity.Keypair.Public); err != nil {
		t.Fatal(err)
	}
	// Keep the write sides open. The server must reject each header without
	// waiting for a body, leaving every slot available to the owner.
	var held []*keywire.Stream
	for range batchSlots {
		stream, err := member.OpenExtensionStream(ctx, host.Identity.Keypair.Public, receiver.cfg.Service)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = stream.Close() })
		if _, err := stream.Write(append(receiver.namespace[:], batchRequest)); err != nil {
			t.Fatal(err)
		}
		held = append(held, stream)
	}
	for _, stream := range held {
		if err := stream.SetDeadline(time.Now().Add(deliverWait / 2)); err != nil {
			t.Fatal(err)
		}
		var ack [1]byte
		if n, err := stream.Read(ack[:]); n != 0 || err == nil || len(receiver.slots) != 0 {
			t.Fatalf("member batch occupied a slot or received a reply: %d, %v", n, err)
		}
	}
	if got := memberStreams.Load(); got != batchSlots {
		t.Fatalf("handler received %d member streams, want %d", got, batchSlots)
	}
	if err := outbound.deliver(ctx, 1, batch); err != nil {
		t.Fatal(err)
	}
	select {
	case from := <-plugin.received:
		if from != 2 {
			t.Fatalf("sender %d", from)
		}
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	// Only an owner may reach ServeSnapshot's membership check, even
	// for a digest the server does not have.
	digest := [32]byte{1}
	before := plugin.membershipChecks.Load()
	if _, err := memberTransport.Fetch(ctx, 1, digest); err == nil || plugin.membershipChecks.Load() != before {
		t.Fatal("member reached snapshot serving")
	}
	if _, err := outbound.Fetch(ctx, 1, digest); err == nil || plugin.membershipChecks.Load() != before+1 {
		t.Fatal("owner did not reach snapshot serving for missing digest")
	}
	// A dialer returning a member stream for an owner must also fail
	// on the fetching side, before sending the request.
	misdirected := receiver.cfg
	misdirected.Open = func(ctx context.Context, _ keywire.NodeID, service byte) (*keywire.Stream, error) {
		return server.OpenExtensionStream(ctx, device.Keypair.Public, service)
	}
	fetcher, err := New(ctx, misdirected)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fetcher.Fetch(ctx, 2, digest); !errors.Is(err, errPeer) {
		t.Fatalf("fetch from a member: %v", err)
	}
	collision := keywire.NodeID{2, 1}
	for _, peer := range []keywire.Peer{{Role: keywire.RoleOwner, Node: collision}, {Role: keywire.RoleOwner, Node: self}, {Role: keywire.RoleMember, Node: other}, {Role: keywire.RoleOwner}} {
		if _, ok := receiver.source(peer); ok {
			t.Fatalf("accepted %v", peer)
		}
	}
	ambiguous := Transport{cfg: Config{Self: self, ID: id, Others: func() []keywire.NodeID { return []keywire.NodeID{other, collision} }}}
	if _, ok := ambiguous.source(keywire.Peer{Role: keywire.RoleOwner, Node: other}); ok {
		t.Fatal("accepted ambiguous id")
	}
}

func TestMalformedBatch(t *testing.T) {
	header := func(count uint16, size uint32) []byte {
		return binary.BigEndian.AppendUint32(binary.BigEndian.AppendUint16(nil, count), size)
	}
	overflow := append(header(2, maxMessage), make([]byte, maxMessage)...)
	overflow = binary.BigEndian.AppendUint32(overflow, maxBatch-maxMessage+1)
	for name, data := range map[string][]byte{
		"empty": nil, "zero count": header(0, 1), "count": header(maxCount+1, 1), "zero length": header(1, 0),
		"size": header(1, maxMessage+1), "truncated": append(header(2, 1), 1), "trailing": append(header(1, 1), 1, 2), "total": overflow,
	} {
		if batch, err := readBatch(bytes.NewReader(data)); err == nil || batch != nil {
			t.Errorf("accepted %s", name)
		}
	}
}
