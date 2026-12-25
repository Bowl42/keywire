package nodekit

import (
	"context"
	"errors"
	"fmt"
	"time"

	keywire "github.com/openvandra/keywire/go"
)

// JoinOptions name the Node to join and how this device appears in its
// Network.
type JoinOptions struct {
	// App is the application, as keywire.Config.App.
	App string
	// Domain is the signature namespace, as keywire.Config.Domain.
	Domain keywire.Domain
	// URL and Remote are where the Node is reached and its static key.
	URL     string
	Remote  keywire.Key
	Network keywire.NetworkID
	// Node, when set, makes URL a relay's, through which this device pairs
	// with the Node of that id (see keywire.Network.PairRelay).
	Node keywire.NodeID
	// Secret is the invite's; nil knocks, for a person at the Node to let
	// this device in.
	Secret []byte
	// Data is what the Node's application has a joining device bring
	// (keywire.PairRequest.Data).
	Data []byte
	// Self is how this device names itself in its records.
	Self Self
	// Signing has JoinMember state the identity's signing key, so that the
	// member's record carries it and the member can sign statements
	// (Member.SignStatement). A Node always states its key.
	Signing bool
	// Code is told the pairing code to show while the Node decides.
	Code   func(string)
	Limits keywire.Limits
	// Force discards a Network the device already holds with any device
	// but itself in it. Without it, Join refuses to.
	Force bool
	// Now is the roster's clock, time.Now if nil.
	Now func() time.Time
}

// ErrHeld is Join's refusal to discard a Network with other devices in it.
var ErrHeld = errors.New("nodekit: this device holds a Network with other devices; join with Force to discard it")

// Join makes this device an owner of another Node's Network. It pairs new
// keys with the Node, pulls the roster, signs its own Node record, and
// keeps the roster and then the identity, so that one kept is always a
// Network's owner. It does not use the Network it opens to pair after it
// returns.
func Join(ctx context.Context, ids IdentityStore, rosters keywire.RosterStore, opts JoinOptions) (*Node, error) {
	if err := opts.Self.check(); err != nil {
		return nil, err
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	old, err := rosters.Load()
	if err != nil {
		return nil, err
	}
	if err := held(ids, old, opts.Now, opts.Domain); err != nil && !opts.Force {
		return nil, err
	}
	id, err := newIdentity(opts.Network)
	if err != nil {
		return nil, err
	}
	r, err := keywire.OpenRoster(id.Network, keywire.MemoryRosterStore(), opts.Now, opts.Domain)
	if err != nil {
		return nil, err
	}
	n := &Node{Identity: id, Roster: r}
	if err := pairAndPull(ctx, opts, id, r, keywire.PairRequest{Kind: keywire.PairNode, Name: opts.Self.Name, SigningKey: id.Signer().Public(), Data: opts.Data}); err != nil {
		return nil, err
	}
	if !n.owner() {
		return nil, errors.New("nodekit: the Node's roster does not have this device as an owner with its signing key")
	}
	if err := r.Grant(id.Signer(), keywire.Grant{Kind: keywire.GrantNode, Name: opts.Self.Name, Meta: opts.Self.Meta}); err != nil {
		return nil, err
	}
	if err := rosters.Save(r.Records()); err != nil {
		return nil, err
	}
	if err := ids.Save(id); err != nil {
		return nil, errors.Join(err, rosters.Save(old))
	}
	if n.Roster, err = keywire.OpenRoster(id.Network, rosters, opts.Now, opts.Domain); err != nil {
		return nil, err
	}
	return n, nil
}

// pairAndPull pairs id with the Node opts name, asking req, and pulls the
// Node's roster into r. The Network it pairs over is passive, and closed
// before it returns.
func pairAndPull(ctx context.Context, opts JoinOptions, id Identity, r *keywire.Roster, req keywire.PairRequest) error {
	network, err := keywire.New(keywire.Config{Domain: opts.Domain, App: opts.App, Network: id.Network, Keypair: id.Keypair, Signer: id.Signer(), Roster: r, Limits: opts.Limits, Passive: true})
	if err != nil {
		return err
	}
	defer func() { _ = network.Close() }()
	code := opts.Code
	if code == nil {
		code = func(string) {}
	}
	if opts.Node == (keywire.NodeID{}) {
		_, err = network.Pair(ctx, opts.URL, opts.Remote, opts.Secret, req, code)
	} else {
		_, err = network.PairRelay(ctx, opts.URL, opts.Node, opts.Remote, opts.Secret, req, code)
	}
	if err != nil {
		return err
	}
	if err := network.SyncRoster(ctx, opts.Remote); err != nil {
		return fmt.Errorf("nodekit: pulling the roster: %w", err)
	}
	return nil
}

// held is ErrHeld if the device holds a Network with any device but itself.
func held(ids IdentityStore, records [][]byte, now func() time.Time, ds ...keywire.Domain) error {
	if len(records) == 0 {
		return nil
	}
	id, ok, err := ids.Load()
	if err != nil {
		return err
	}
	if !ok {
		return ErrHeld
	}
	store := keywire.MemoryRosterStore()
	if err := store.Save(records); err != nil {
		return err
	}
	r, err := keywire.OpenRoster(id.Network, store, now, ds...)
	if err != nil {
		return err
	}
	if len(r.Records()) == len(records) && r.Pristine(id.Signer().Public(), id.Keypair.Public) {
		return nil
	}
	return ErrHeld
}
