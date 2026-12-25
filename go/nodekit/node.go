package nodekit

import (
	"errors"
	"time"

	keywire "github.com/openvandra/keywire/go"
)

// Node is a device that signs for its Network: its identity and the roster
// it holds.
type Node struct {
	Identity Identity
	Roster   *keywire.Roster
}

// Self is how a Node names itself in its records.
type Self struct {
	// Name is 1 to 64 bytes, as keywire.ValidName takes.
	Name string
	// Meta is what its node record says of it for the application, at
	// most keywire.MaxMeta bytes.
	Meta []byte
}

// check refuses a Self a roster does not take.
func (s Self) check() error {
	if !keywire.ValidName(s.Name) {
		return errors.New("nodekit: Self.Name must be 1 to 64 bytes of UTF-8 a roster takes")
	}
	if len(s.Meta) > keywire.MaxMeta {
		return errors.New("nodekit: Self.Meta must be at most keywire.MaxMeta bytes")
	}
	return nil
}

// Open opens the Node whose identity ids keeps and whose roster rosters
// keeps. With no identity kept, it draws one for a new Network and keeps
// it; the first owner of a new Network signs itself in under self, which
// is otherwise unused. now is the roster's clock, time.Now if nil.
//
// Omit ds for the default domain, or pass the domain used to create the roster.
// It refuses an identity that is not an owner of its Network with its
// signing key, which a Join that did not finish would leave.
func Open(ids IdentityStore, rosters keywire.RosterStore, self Self, now func() time.Time, ds ...keywire.Domain) (*Node, error) {
	if now == nil {
		now = time.Now
	}
	id, ok, err := ids.Load()
	if err != nil {
		return nil, err
	}
	if !ok {
		if err := self.check(); err != nil {
			return nil, err
		}
		if id, err = NewIdentity(ds...); err != nil {
			return nil, err
		}
	}
	r, err := keywire.OpenRoster(id.Network, rosters, now, ds...)
	if err != nil {
		return nil, err
	}
	n := &Node{Identity: id, Roster: r}
	if n.owner() {
		return n, nil
	}
	if !id.Genesis(ds...) || len(r.Records()) != 0 {
		return nil, errors.New("nodekit: the roster does not have this identity as an owner with its signing key")
	}
	signer := id.Signer()
	for _, g := range []keywire.Grant{
		{Kind: keywire.GrantOwnerAdd, Signing: signer.Public(), Noise: id.Keypair.Public, Name: self.Name},
		{Kind: keywire.GrantNode, Name: self.Name, Meta: self.Meta},
	} {
		if err := r.Grant(signer, g); err != nil {
			return nil, err
		}
	}
	if !n.owner() {
		return nil, errors.New("nodekit: a new Network did not take its first owner")
	}
	// Kept last: an identity kept is one its roster has signed in.
	if !ok {
		if err := ids.Save(id); err != nil {
			return nil, err
		}
	}
	return n, nil
}

// Config is a keywire.Config with the Node's Network, keys and roster set.
func (n *Node) Config() keywire.Config {
	return keywire.Config{Domain: n.Roster.Domain(), Network: n.Identity.Network, Keypair: n.Identity.Keypair, Signer: n.Identity.Signer(), Roster: n.Roster}
}

// owner reports whether the roster admits the Node as an owner with its
// own signing key.
func (n *Node) owner() bool {
	role, _, ok := n.Roster.Admit(n.Identity.Keypair.Public)
	if !ok || role != keywire.RoleOwner {
		return false
	}
	signing := n.Identity.Signer().Public()
	for _, o := range n.Roster.Owners() {
		if o.NoiseKey == n.Identity.Keypair.Public && o.SigningKey == signing {
			return true
		}
	}
	return false
}
