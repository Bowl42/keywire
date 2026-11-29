package keywire

import "testing"

func TestOwnersGetTheirOwnNodeAndShareOneOnlyInConflict(t *testing.T) {
	genesis := NewSigner([32]byte{1})
	r := openTestRoster(t, GenesisNetwork(genesis.Public()), MemoryRosterStore())
	grant := func(signing [32]byte, noise Key, node NodeID) {
		t.Helper()
		if err := r.Grant(genesis, Grant{Kind: GrantOwnerAdd, Signing: signing, Noise: noise, Node: node, Name: "Node"}); err != nil {
			t.Fatal(err)
		}
	}
	grant(genesis.Public(), Key{1}, NodeID{})
	second := NewSigner([32]byte{2})
	grant(second.Public(), Key{2}, NodeID{})
	owners := r.Owners()
	if len(owners) != 2 || owners[0].Node == (NodeID{}) || owners[1].Node == (NodeID{}) || owners[0].Node == owners[1].Node {
		t.Fatalf("owners %+v", owners)
	}
	taken := owners[0].Node
	if owners[1].SigningKey == second.Public() {
		taken = owners[1].Node
	}
	// A third Node given the second's id, as when its keys are replaced
	// before the old ones are removed.
	grant(NewSigner([32]byte{3}).Public(), Key{3}, taken)
	for _, o := range r.Owners() {
		if o.Conflict != (o.Node == taken) {
			t.Errorf("owner %s: conflict %v", o.Node, o.Conflict)
		}
	}
	for _, owner := range r.Owners() {
		node, ok := r.NodeOf(owner.NoiseKey)
		if ok == owner.Conflict || (ok && node != owner.Node) || (!ok && node != (NodeID{})) {
			t.Errorf("NodeOf(%s) = %s, %v; owner %+v", owner.NoiseKey, node, ok, owner)
		}
	}
	if node, ok := r.NodeOf(Key{99}); ok || node != (NodeID{}) {
		t.Fatalf("unknown key has a Node: %s", node)
	}
	for key, want := range map[Key]bool{{1}: true, {2}: false, {3}: false} {
		if _, _, ok := r.Admit(key); ok != want {
			t.Errorf("%s admitted %v, want %v", key, ok, want)
		}
	}
	if err := r.RemoveOwner(genesis, second.Public()); err != nil {
		t.Fatal(err)
	}
	if _, _, ok := r.Admit(Key{3}); !ok {
		t.Error("the replacement is not admitted once the old keys are removed")
	}
}
