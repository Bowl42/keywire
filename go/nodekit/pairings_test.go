package nodekit

import (
	"context"
	"errors"
	"reflect"
	"testing"
	"testing/synctest"
	"time"

	keywire "github.com/openvandra/keywire/go"
)

func TestPairingsAreBoundedAndAnsweredOnce(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		changes := 0
		p := Pairings{Max: 2, Changed: func() { changes++ }}
		ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
		defer cancel()
		results := make(chan bool, 3)
		wait := func(key byte, code string) {
			go func() {
				pr := keywire.Pairing{Method: keywire.PairKnock, Key: keywire.Key{key}, Code: code, Request: keywire.PairRequest{Kind: keywire.PairDevice, Name: "Synthetic", Data: []byte("secret")}}
				results <- p.Approve(ctx, pr).Allow
			}()
			synctest.Wait()
		}
		wait(1, "111111")
		time.Sleep(time.Second)
		wait(2, "111111")
		wait(3, "333333")
		if got := <-results; got {
			t.Fatal("a pairing past Max waited")
		}
		list := p.List()
		if len(list) != 2 || list[0].Key != (keywire.Key{1}) || list[1].Key != (keywire.Key{2}) {
			t.Fatalf("list %+v", list)
		}
		if !list[0].Expires.Equal(list[0].Started.Add(time.Minute)) {
			t.Fatalf("expires %v, started %v", list[0].Expires, list[0].Started)
		}
		if err := p.AnswerCode("111111", true); !errors.Is(err, ErrAmbiguousCode) {
			t.Fatalf("ambiguous code: %v", err)
		}
		if err := p.AnswerCode("999999", true); !errors.Is(err, ErrNoPairing) {
			t.Fatalf("unknown code: %v", err)
		}
		if !p.Answer(list[0].ID, true) || p.Answer(list[0].ID, false) {
			t.Fatal("a pairing was answered twice")
		}
		if !<-results {
			t.Fatal("a pairing let in was refused")
		}
		if err := p.AnswerCode("111111", false); err != nil {
			t.Fatal(err)
		}
		if <-results {
			t.Fatal("a pairing turned away was let in")
		}
		if len(p.List()) != 0 || changes != 4 {
			t.Fatalf("left %v, changes %d", p.List(), changes)
		}
		wait(4, "444444")
		cancel()
		if <-results || len(p.List()) != 0 {
			t.Fatal("a pairing outlived its context")
		}
	})
}

// The gate holds back knocks alone: an invite pairing reaches the approver
// while the gate is shut, and comes back on the approver's terms.
func TestKnockGatePassesInvites(t *testing.T) {
	var clock atomicTime
	clock.set(time.UnixMilli(1_800_000_000_000))
	gate := KnockGate{Now: clock.get}
	terms := keywire.Approval{Allow: true, Expires: clock.get().Add(time.Hour), Temporary: true, Meta: []byte{1}}
	asked := 0
	approve := gate.Wrap(func(_ context.Context, p keywire.Pairing) keywire.Approval {
		asked++
		if p.Method == keywire.PairKnock {
			return keywire.Approval{}
		}
		return terms
	})
	knock, invite := keywire.Pairing{Method: keywire.PairKnock}, keywire.Pairing{Method: keywire.PairInvite}
	if approve(t.Context(), knock).Allow || asked != 1 {
		t.Fatal("a knock turned away was let in")
	}
	if approve(t.Context(), knock).Allow || asked != 1 {
		t.Fatal("a knock got through a shut gate")
	}
	if got := approve(t.Context(), invite); !reflect.DeepEqual(got, terms) || asked != 2 {
		t.Fatalf("an invite through a shut gate: %+v", got)
	}
}

func TestSettingsRefuseNegativeValues(t *testing.T) {
	defer func() {
		if recover() == nil {
			t.Fatal("a negative Max was taken")
		}
	}()
	p := Pairings{Max: -1}
	p.Approve(t.Context(), keywire.Pairing{})
}
