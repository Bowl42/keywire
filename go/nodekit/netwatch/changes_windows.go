package netwatch

import (
	"context"
	"sync"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Callbacks made by windows.NewCallback are never freed, and a process
// gets a limited number: one serves every watch, for each kind of change.
var (
	callbackOnce sync.Once
	callback     uintptr
	watchersMu   sync.Mutex
	watchers     = map[chan struct{}]struct{}{}
)

// changed is called by the IP Helper for an interface, address or route
// that came, went or changed. It must not block: cancelling a
// notification waits for its callbacks.
func changed(_, _, _ uintptr) uintptr {
	watchersMu.Lock()
	defer watchersMu.Unlock()
	for out := range watchers {
		select {
		case out <- struct{}{}:
		default:
		}
	}
	return 0
}

func changes(ctx context.Context) (<-chan struct{}, error) {
	callbackOnce.Do(func() { callback = windows.NewCallback(changed) })
	out := make(chan struct{}, 1)
	watchersMu.Lock()
	watchers[out] = struct{}{}
	watchersMu.Unlock()
	var handles []windows.Handle
	stop := func() {
		// Once these return, no callback for them runs.
		for _, h := range handles {
			_ = windows.CancelMibChangeNotify2(h)
		}
		watchersMu.Lock()
		delete(watchers, out)
		watchersMu.Unlock()
		close(out)
	}
	for _, notify := range []func(uint16, uintptr, unsafe.Pointer, bool, *windows.Handle) error{
		windows.NotifyIpInterfaceChange,
		windows.NotifyUnicastIpAddressChange,
		windows.NotifyRouteChange2,
	} {
		var h windows.Handle
		if err := notify(windows.AF_UNSPEC, callback, nil, false, &h); err != nil {
			stop()
			return nil, err
		}
		handles = append(handles, h)
	}
	go func() {
		<-ctx.Done()
		stop()
	}()
	return out, nil
}
