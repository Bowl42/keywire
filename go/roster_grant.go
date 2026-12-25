package keywire

import (
	"crypto/rand"
	"errors"
	"fmt"
	"time"

	"github.com/Bowl42/keywire/go/internal/roster"
	"github.com/Bowl42/keywire/go/internal/wirepb"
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
	// GrantOwnerRemove ends the owner signing with Signing, and with it all
	// it granted: what an owner that stays had granted a service before
	// counts again. Roster.RemoveOwner carries its grants over.
	GrantOwnerRemove GrantKind = 4
	// GrantNode is the signing owner's or service's own node record: its
	// Name, Meta, Endpoints and Relays.
	GrantNode GrantKind = 5
	// GrantNetwork names the Network Name.
	GrantNetwork GrantKind = 6
	// GrantService makes Noise, signing with Signing, a Node that serves
	// App until Expires. It replaces whatever any owner granted Signing
	// before: with another Noise, the key it had is admitted no more, but
	// one that was lost should be revoked too. It fails, and signs nothing,
	// if the roster would not admit Noise as that service: its key revoked
	// or an owner's, Signing an owner's, present or past, Node another
	// Node's, or Expires past.
	GrantService GrantKind = 8
)

// Grant is a record for Roster.Grant to sign. Each kind uses the fields
// its comment names; the others must be zero.
type Grant struct {
	// Kind is the kind of record. Required.
	Kind GrantKind
	// Noise is the static key a member, revoke, owner-add or service
	// record is of.
	Noise Key
	// Signing is the signing key an owner-add, owner-remove or service
	// record is of; for a member record, the key the member signs
	// statements with, or zero for none. A member grant without it drops
	// the key the member had: a renewal copies Member.SigningKey.
	Signing [32]byte
	// Node is the Node an owner-add makes an owner, or a service grant a
	// service. If it is zero, a service keeps the one Signing has, and a
	// new one is drawn otherwise.
	Node NodeID
	// Name names the device or the Network, as ValidName requires.
	Name string
	// Meta is what a member, service or node record says of its device for
	// the application, at most MaxMeta bytes; other kinds carry none.
	Meta []byte
	// App is the application a member or service belongs to: 1 to 64 bytes
	// of a-z, 0-9, '.', '-' and '_'; required for a service, and empty for
	// a member of none. The owner decides it, and never takes it from what
	// the device says. A member grant without it drops the one the member
	// had: a renewal copies Member.App.
	App string
	// Expires ends a member, at most 31 days from now, or a service, at
	// most 45.
	Expires time.Time
	// Endpoints are where a Node takes connections: at most 4 ws or wss
	// URLs ValidEndpoint takes.
	Endpoints []string
	// Relays are the relays a Node registers at: at most 2 such URLs.
	Relays []string
	// Temporary marks a member record: see Member.Temporary.
	Temporary bool
}

// serviceNode is the NodeID the service signing with signing has, or a new
// one. The caller holds r.mu.
func (r *Roster) serviceNode(signing [32]byte) NodeID {
	for _, v := range r.state.Services(r.now()) {
		if v.SigningKey == signing {
			return NodeID(v.NodeID)
		}
	}
	return r.newNode()
}

// newNode draws a NodeID no owner or service has. The caller holds r.mu.
func (r *Roster) newNode() NodeID {
	for {
		var id NodeID
		_, _ = rand.Read(id[:])
		taken := id == NodeID{}
		for _, o := range r.state.Owners() {
			taken = taken || o.NodeID == [16]byte(id)
		}
		for _, v := range r.state.Services(r.now()) {
			taken = taken || v.NodeID == [16]byte(id)
		}
		if !taken {
			return id
		}
	}
}

// Grant signs g with s, an owner's Signer or, for GrantNode alone, a
// service's, and applies the record; an error says why the roster did not
// take it.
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
	last := max(r.issued[s.Public()], r.state.SignerSeq(s.Public()))
	var other uint64
	switch g.Kind {
	case GrantNetwork:
		// A rename must supersede the name learned from any other owner.
		for _, d := range r.state.Digests() {
			other = max(other, d.MaxSeq)
		}
	case GrantService:
		// So must a service record those any other owner signed.
		other = r.state.ServiceSeq(g.Signing)
	}
	seq, ok := roster.SeqAbove(last, other, uint64(max(0, r.now().UnixMilli())))
	if !ok && other > last {
		r.mu.Unlock()
		return errors.New("keywire: another owner signed the record to replace too far ahead of this device's clock: remove that owner, or grant under a new signing key")
	}
	p := &wirepb.RecordPayload{Kind: wirepb.RecordKind(g.Kind), Seq: seq}
	switch g.Kind {
	case GrantMember:
		p.SubjectNoiseKey, p.Name, p.ExpiresMs, p.Meta, p.Temporary = g.Noise[:], g.Name, uint64(max(0, g.Expires.UnixMilli())), g.Meta, g.Temporary
		p.App = g.App
		if g.Signing != ([32]byte{}) {
			p.SubjectSigningKey = g.Signing[:]
		}
	case GrantService:
		if g.Node == (NodeID{}) {
			g.Node = r.serviceNode(g.Signing)
		}
		p.SubjectNoiseKey, p.SubjectSigningKey, p.NodeId = g.Noise[:], g.Signing[:], g.Node[:]
		p.Name, p.ExpiresMs, p.Meta, p.App = g.Name, uint64(max(0, g.Expires.UnixMilli())), g.Meta, g.App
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
	if g.Kind == GrantService {
		now, next := r.now(), *r.state
		result, err := next.Apply([][]byte{env}, now)
		if err == nil && result.Results[0].Accepted {
			if n, ok := next.Node([32]byte(g.Noise), now); !ok || n.SigningKey != g.Signing || n.Rank.Seq != p.Seq {
				r.mu.Unlock()
				return errors.New("keywire: the service would not be admitted: its key is revoked or an owner's, its NodeID another Node's, or its expiry past")
			}
		}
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
