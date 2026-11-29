package mux

import (
	"context"
	"errors"
	"io"
	"testing"
	"time"
)

func serviceSessions(t *testing.T) (*Session, *Session) {
	t.Helper()
	cfg := testConfig
	cfg.ServiceTimeout = 100 * time.Millisecond
	return sessionsWith(t, cfg, cfg)
}

func requireReset(t *testing.T, st *Stream) {
	t.Helper()
	var reset *ResetError
	if _, err := st.Read(make([]byte, 1)); !errors.As(err, &reset) || !reset.Remote || reset.Code != CodeRefused {
		t.Fatalf("want remote refusal, got %v", err)
	}
}

func TestServicesRejectAndKeepConnection(t *testing.T) {
	a, b := serviceSessions(t)
	for _, service := range []byte{1, 2, 3, 9, 15, 16, 255} {
		st, err := a.OpenServiceStream(ctx(t), service)
		if err != nil {
			t.Fatal(err)
		}
		requireReset(t, st)
	}
	st, err := a.OpenServiceStream(ctx(t), 0)
	if err != nil {
		t.Fatal(err)
	}
	// The service byte alone must make the stream available.
	peer, err := b.AcceptStream(ctx(t))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.Write([]byte("payload")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 7)
	if _, err := io.ReadFull(peer, buf); err != nil || string(buf) != "payload" {
		t.Fatalf("got %q, %v", buf, err)
	}
}

func TestSilentServiceDoesNotBlockAccept(t *testing.T) {
	a, b := serviceSessions(t)
	silent, err := a.OpenStream(ctx(t))
	if err != nil {
		t.Fatal(err)
	}
	st, err := a.OpenServiceStream(ctx(t), 0)
	if err != nil {
		t.Fatal(err)
	}
	peer, err := b.AcceptStream(ctx(t))
	if err != nil || peer.ID() != st.ID() {
		t.Fatalf("accepted %v, %v", peer, err)
	}
	requireReset(t, silent)
	if _, err := st.Write([]byte("ok")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 2)
	if _, err := io.ReadFull(peer, buf); err != nil || string(buf) != "ok" {
		t.Fatalf("got %q, %v", buf, err)
	}
}

func TestRegisteredServices(t *testing.T) {
	a, b := serviceSessions(t)
	for _, service := range []byte{1, 2, 3} {
		incoming := make(chan *Stream, 1)
		b.RegisterService(service, func(st *Stream) { incoming <- st })
		st, err := a.OpenServiceStream(ctx(t), service)
		if err != nil {
			t.Fatal(err)
		}
		select {
		case peer := <-incoming:
			if peer.ID() != st.ID() {
				t.Fatal("handler got another stream")
			}
			peer.Reset(CodeCancel)
		case <-ctx(t).Done():
			t.Fatal("service byte alone did not dispatch")
		}
	}
}

func TestExtensionTableSharedBySessions(t *testing.T) {
	type got struct {
		owner any
		st    *Stream
	}
	incoming := make(chan got, 1)
	var table ExtensionTable
	for _, service := range []byte{16, 255} {
		table.Set(service, func(owner any, st *Stream) { incoming <- got{owner, st} })
	}
	cfg := testConfig
	cfg.ServiceTimeout = 100 * time.Millisecond
	for _, owner := range []string{"first", "second"} {
		served := cfg
		served.Extensions, served.Owner = &table, owner
		a, _ := sessionsWith(t, cfg, served)
		for _, service := range []byte{16, 255} {
			st, err := a.OpenServiceStream(ctx(t), service)
			if err != nil {
				t.Fatal(err)
			}
			select {
			case g := <-incoming:
				if g.owner != owner || g.st.ID() != st.ID() {
					t.Fatalf("service %d: owner %v, stream %d", service, g.owner, g.st.ID())
				}
				g.st.Reset(CodeCancel)
			case <-ctx(t).Done():
				t.Fatalf("service %d not dispatched", service)
			}
		}
		// An extension service the table leaves unclaimed is refused.
		st, err := a.OpenServiceStream(ctx(t), 17)
		if err != nil {
			t.Fatal(err)
		}
		requireReset(t, st)
	}
}

func TestExtensionTableTakesNoCoreService(t *testing.T) {
	defer func() {
		if recover() == nil {
			t.Fatal("core service set in an extension table")
		}
	}()
	var table ExtensionTable
	table.Set(15, func(any, *Stream) {})
}

func TestServicesInstalledBeforeReading(t *testing.T) {
	a, b := newPipe()
	record := appendFrame(nil, frame{typ: frameOpen, stream: 1})
	record = appendFrame(record, frame{typ: frameData, stream: 1, data: []byte{1}})
	if err := a.WriteRecord(ctx(t), record); err != nil {
		t.Fatal(err)
	}
	cfg := testConfig
	cfg.ServiceTimeout = time.Second
	incoming := make(chan *Stream, 1)
	cfg.Services[1] = func(st *Stream) { incoming <- st }
	s := New(b, cfg)
	t.Cleanup(s.Close)
	select {
	case st := <-incoming:
		if st.ID() != 1 {
			t.Fatal("handler got another stream")
		}
	case <-ctx(t).Done():
		t.Fatal("first record arrived before service registration")
	}
}

func TestPendingServicesShareBacklog(t *testing.T) {
	p, _ := newPipe()
	cfg := testConfig
	cfg.ServiceTimeout = time.Second
	b := New(p, cfg)
	t.Cleanup(b.Close)
	// Inject OPENs directly so the assertion does not depend on scheduling.
	for id := uint64(1); id <= 9; id += 2 {
		if err := b.handleRecord(appendFrame(nil, frame{typ: frameOpen, stream: id})); err != nil {
			t.Fatal(err)
		}
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.pendingServices != testConfig.AcceptBacklog || len(b.streams) != testConfig.AcceptBacklog {
		t.Fatalf("pending=%d streams=%d", b.pendingServices, len(b.streams))
	}
}

func TestServiceOpenCancellationWhileCreditExhausted(t *testing.T) {
	a, b := serviceSessions(t)
	a.mu.Lock()
	a.connSend = 0
	a.mu.Unlock()
	wait, cancel := context.WithTimeout(ctx(t), 20*time.Millisecond)
	defer cancel()
	if _, err := a.OpenServiceStream(wait, 0); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("want cancellation, got %v", err)
	}
	a.mu.Lock()
	if len(a.streams) != 0 || a.nextID != 1 {
		t.Error("cancelled open retained a stream or consumed an id")
	}
	a.addConnSendLocked(ConnWindow)
	a.mu.Unlock()
	st, err := a.OpenServiceStream(ctx(t), 0)
	if err != nil {
		t.Fatal(err)
	}
	peer, err := b.AcceptStream(ctx(t))
	if err != nil || peer.ID() != st.ID() {
		t.Fatalf("accepted %v, %v", peer, err)
	}
}

func TestPendingServicesRespectStreamLimit(t *testing.T) {
	p, _ := newPipe()
	cfg := testConfig
	cfg.MaxStreams = 2
	cfg.ServiceTimeout = time.Second
	b := New(p, cfg)
	t.Cleanup(b.Close)
	for id := uint64(1); id <= 5; id += 2 {
		if err := b.handleRecord(appendFrame(nil, frame{typ: frameOpen, stream: id})); err != nil {
			t.Fatal(err)
		}
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.pendingServices != 2 || len(b.streams) != 2 {
		t.Fatalf("pending=%d streams=%d", b.pendingServices, len(b.streams))
	}
}

func TestServiceRefusalFloodIsBounded(t *testing.T) {
	p, _ := newPipe()
	cfg := testConfig
	cfg.ServiceTimeout = time.Second
	b := New(p, cfg)
	t.Cleanup(b.Close)
	var record []byte
	for i := range cfg.MaxStreams + 1 {
		id := uint64(2*i + 1)
		record = appendFrame(record, frame{typ: frameOpen, stream: id})
		record = appendFrame(record, frame{typ: frameData, stream: id, data: []byte{9}})
	}
	if err := b.handleRecord(record); err == nil {
		t.Fatal("service refusal flood was allowed to grow the reset queue")
	}
}
