package keywire

import (
	"crypto/rand"
	"fmt"
	"time"

	"github.com/openvandra/keywire/go/internal/roster"
	"github.com/openvandra/keywire/go/internal/wirepb"
)

// GrantKind is the kind of record a Grant signs.
type GrantKind uint8

const (
	// GrantMember admits Noise as a member, named Name, until Expires.
	GrantMember GrantKind = 1
	// GrantRevoke ends Noise's membership before it expires.
	GrantRevoke GrantKind = 2
	// GrantOwnerAdd makes Noise, signing with Signing, an owner Node.
	GrantOwnerAdd GrantKind = 3
	// GrantOwnerRemove ends the owner signing with Signing.
	GrantOwnerRemove GrantKind = 4
	// GrantNode is the signing owner's own node record: its Name, Meta,
	// Endpoints and Relays.
	GrantNode GrantKind = 5
	// GrantNetwork names the Network Name.
	GrantNetwork GrantKind = 6
)

// Grant is a record for Roster.Grant to sign. Each kind uses the fields
// its comment names; the others must be zero.
type Grant struct {
	// Kind is the kind of record. Required.
	Kind GrantKind
	// Noise is the static key a member, revoke or owner-add record is of.
	Noise Key
	// Signing is the signing key an owner-add or owner-remove record is
	// of; for a member record, the key the member signs statements with,
	// or zero for none. A member grant without it drops the key the
	// member had: a renewal copies Member.SigningKey.
	Signing [32]byte
	// Node is the Node an owner-add makes an owner; a new one is drawn if
	// it is zero.
	Node NodeID
	// Name names the device or the Network, as ValidName requires.
	Name string
	// Meta is what a member or node record says of its device for the
	// application, at most MaxMeta bytes; other kinds carry none.
	Meta []byte
	// Expires ends a member's membership, at most 31 days from now.
	Expires time.Time
	// Endpoints are where a Node takes connections: at most 4 ws or wss
	// URLs ValidEndpoint takes.
	Endpoints []string
	// Relays are the relays a Node registers at: at most 2 such URLs.
	Relays []string
	// Temporary marks a member record: see Member.Temporary.
	Temporary bool
}

// newNode draws a NodeID no owner has. The caller holds r.mu.
func (r *Roster) newNode() NodeID {
	for {
		var id NodeID
		_, _ = rand.Read(id[:])
		taken := id == NodeID{}
		for _, o := range r.state.Owners() {
			taken = taken || o.NodeID == [16]byte(id)
		}
		if !taken {
			return id
		}
	}
}

// Grant signs g with s, an owner's Signer, and applies the record; an
// error says why the roster did not take it.
//
// A record that leaves a connected member no longer admitted, such as a
// revoke, has taken effect on every Network using the roster by the time
// Grant returns: every stream of the member's connections has failed, no
// new one but roster sync is accepted, nothing more is delivered to the
// application or extensions, and the member is offline (Network.Connected,
// Peers, Watch); each connection closes within 2 s, after a last roster
// sync tells the member (spec/roster.md, Revocation on a live connection).
func (r *Roster) Grant(s Signer, g Grant) error {
	r.mu.Lock()
	seq := r.issued[s.Public()]
	for _, d := range r.state.Digests() {
		if d.Signer == s.Public() {
			seq = max(seq, d.MaxSeq)
		}
		// A rename must supersede the name learned from any other owner.
		if g.Kind == GrantNetwork {
			seq = max(seq, d.MaxSeq)
		}
	}
	p := &wirepb.RecordPayload{Kind: wirepb.RecordKind(g.Kind), Seq: roster.NextSeq(seq, uint64(max(0, r.now().UnixMilli())))}
	switch g.Kind {
	case GrantMember:
		p.SubjectNoiseKey, p.Name, p.ExpiresMs, p.Meta, p.Temporary = g.Noise[:], g.Name, uint64(max(0, g.Expires.UnixMilli())), g.Meta, g.Temporary
		if g.Signing != ([32]byte{}) {
			p.SubjectSigningKey = g.Signing[:]
		}
	case GrantRevoke:
		p.SubjectNoiseKey = g.Noise[:]
	case GrantOwnerAdd:
		if g.Node == (NodeID{}) {
			g.Node = r.newNode()
		}
		p.SubjectNoiseKey, p.SubjectSigningKey, p.Name, p.NodeId = g.Noise[:], g.Signing[:], g.Name, g.Node[:]
	case GrantOwnerRemove:
		p.SubjectSigningKey = g.Signing[:]
	case GrantNode:
		p.Name, p.Endpoints, p.Relays, p.Meta = g.Name, g.Endpoints, g.Relays, g.Meta
	case GrantNetwork:
		p.Name = g.Name
	}
	env, err := roster.Sign(s.private, [32]byte(r.id), p, r.domain)
	if err != nil {
		r.mu.Unlock()
		return err
	}
	result, err := r.apply([][]byte{env})
	// Retention can discard a redundant tombstone without keeping its sequence.
	if err == nil && result.Results[0].Accepted {
		r.issued[s.Public()] = p.Seq
	}
	watchers := r.notifications(result.Changed && err == nil)
	r.mu.Unlock()
	for _, changed := range watchers {
		changed()
	}
	if err != nil {
		return err
	}
	if !result.Results[0].Accepted {
		return fmt.Errorf("keywire: grant rejected: %s", result.Results[0].Code)
	}
	return nil
}
