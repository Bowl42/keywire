package keywire

import "testing"

func TestNetworkRenameSupersedesOtherOwner(t *testing.T) {
	r, signer, _ := genesisTestRoster(t)
	other := NewSigner([32]byte{2})
	grantTest(t, r, signer, Grant{Kind: GrantOwnerAdd, Signing: other.Public(), Noise: Key{2}, Name: "Other"})
	grantTest(t, r, signer, Grant{Kind: GrantNetwork, Name: "First"})
	for i := 0; i < 3; i++ {
		grantTest(t, r, signer, Grant{Kind: GrantNetwork, Name: "Ahead"})
	}
	grantTest(t, r, other, Grant{Kind: GrantNetwork, Name: "Renamed"})
	if name, ok := r.NetworkName(); !ok || name != "Renamed" {
		t.Fatalf("rename lost to another owner's sequence: %q, %v", name, ok)
	}
	restored := openTestRoster(t, r.id, r.store)
	if name, ok := restored.NetworkName(); !ok || name != "Renamed" {
		t.Fatalf("restored name %q, %v", name, ok)
	}
}
