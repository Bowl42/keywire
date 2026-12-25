package state_test

import (
	"testing"

	. "github.com/openvandra/keywire/go/state"
	"github.com/openvandra/keywire/go/state/storetest"
)

func TestMemStore(t *testing.T) {
	open := func(t *testing.T, reopen bool) Store {
		if reopen {
			return nil
		}
		s, err := NewMemStore(MemLimits{})
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	storetest.Run(t, open)
	storetest.RunFeeds(t, open)
}

func TestLiveStoreConforms(t *testing.T) {
	storetest.Run(t, func(t *testing.T, reopen bool) Store {
		if reopen {
			return nil
		}
		return NewLiveAsStore()
	})
}

func TestNativeStoreConforms(t *testing.T) {
	open := func(t *testing.T, reopen bool) Store {
		if reopen {
			return nil
		}
		return NewNativeTestStore(t)
	}
	storetest.Run(t, open)
	storetest.RunNative(t, open, NativeTestProbe{})
}
