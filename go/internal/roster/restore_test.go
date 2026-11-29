package roster

import (
	"reflect"
	"slices"
	"testing"
	"time"
)

func TestRestoreWholeRoster(t *testing.T) {
	want, _, network, envs := fullRoster(t)
	slices.Reverse(envs)
	got, result, err := Restore(network, envs, testNow)
	if err != nil || !result.Changed || !reflect.DeepEqual(got.Records(), want.Records()) {
		t.Fatalf("restore: %+v %v", result, err)
	}
	if _, _, err := Restore(network, append(envs, envs[0]), testNow); codeOf(err) != CodeLimit {
		t.Fatalf("oversized restore: %v", err)
	}
}

// Storage holds only what was accepted: a member that expired while stored
// is dropped, but any other refusal fails the restore.
func TestRestoreDropsExpiredAndRefusesInvalid(t *testing.T) {
	_, a, network, genesis := newGenesis(t)
	phone := device("phone-1")
	member := signed(t, a, network, payload(memberKind, 2, phone))
	later := testNow.Add(MemberRetention + 2*time.Hour)
	got, result, err := Restore(network, [][]byte{member, genesis}, later)
	if err != nil || len(got.Records()) != 1 || result.Results[0].Accepted {
		t.Fatalf("restore: %+v %v", result, err)
	}
	bad := slices.Clone(member)
	bad[33] ^= 1
	if _, _, err := Restore(network, [][]byte{bad, genesis}, testNow); codeOf(err) != CodeSignature {
		t.Fatalf("restore with a bad record: %v", err)
	}
	if _, _, err := Restore(network, [][]byte{{1}, genesis}, testNow); err == nil {
		t.Fatal("restore with garbage succeeded")
	}
}

func TestApplyCopyIsIndependent(t *testing.T) {
	state, a, network, _ := newGenesis(t)
	before := state.Records()
	copy := *state
	phone := device("phone-1")
	applyOK(t, &copy, testNow, signed(t, a, network, payload(memberKind, 2, phone)))
	if !reflect.DeepEqual(state.Records(), before) {
		t.Fatal("copy changed original records")
	}
	if _, _, ok := state.Admit(phone.noise, testNow); ok {
		t.Fatal("copy changed original admission")
	}
	members := copy.Members(testNow)
	if len(members) != 1 || members[0].Seq != testSeq(2) {
		t.Fatalf("member sequence: %+v", members)
	}
}
