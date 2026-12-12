package keywire

import (
	"context"
	"github.com/Bowl42/keywire/go/internal/wspath"
	"io"
	"net/http"
	"sync"
	"time"
)

// DrainTransit withdraws the capability and stops new admissions.
// Already reserved circuits have their normal lifetime and idle limits.
func (r *Relay) DrainTransit() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.transit.draining = true
	return len(r.transit.active)
}
func (r *Relay) serveTransit(w http.ResponseWriter, req *http.Request) {
	release := sync.OnceFunc(func() { <-r.pending })
	defer release()
	site := r.cfg.Transit
	r.mu.Lock()
	draining := r.transit.draining
	r.mu.Unlock()
	if draining || site == nil || req.Method != http.MethodGet || !r.allowed(site.Route.Network) {
		http.NotFound(w, req)
		return
	}
	if req.URL.Path == transitCapabilities {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Type", "application/octet-stream")
		_, _ = w.Write(site.manifest(time.Now()))
		return
	}
	id, ok := relayURLNetwork(req.URL.Path)
	if !ok || id != site.Route.Network {
		http.NotFound(w, req)
		return
	}
	ws, err := wspath.AcceptProtocol(w, req, transitChunk+16, transitProtocol)
	if err != nil {
		return
	}
	defer func() { _ = ws.Close() }()
	ctx, cancel := context.WithCancel(req.Context())
	defer cancel()
	go func() {
		select {
		case <-ctx.Done():
		case <-r.done:
			cancel()
		}
	}()
	stop := context.AfterFunc(ctx, func() { _ = ws.Close() })
	defer stop()
	deadline := time.AfterFunc(transitSetup, cancel)
	defer deadline.Stop()
	stage := transitCaller
	if site.Terminal {
		stage = transitNeighbor
	}
	var t transitTicket
	l, err := linkHandshake(ctx, ws, site.Route, r.cfg.Keypair, stage, &t, false)
	if err != nil {
		return
	}
	outer := l
	defer func() { _ = outer.Close() }()
	if site.Terminal {
		if l.status() != nil || l.reply(nil) != nil {
			return
		}
		l, err = linkHandshake(ctx, nestedPath{newFramedStream(l)}, site.Route, r.cfg.Keypair, transitProof, &t, false)
		if err != nil {
			return
		}
	}
	p, err := r.authorizeTransit(l, t)
	if err != nil {
		_ = l.reply(err)
		return
	}
	target, free, err := r.reserve(t, p)
	if err != nil {
		_ = l.reply(err)
		return
	}
	defer free()
	var dst io.ReadWriteCloser
	if target != nil {
		dst, err = r.deliverTransit(ctx, target, t)
	} else {
		dst, err = r.dialNeighbor(ctx, t)
	}
	if err != nil {
		_ = l.reply(err)
		return
	}
	defer func() { _ = dst.Close() }()
	if !t.valid(time.Now()) || l.reply(nil) != nil || !deadline.Stop() {
		return
	}
	life := min(time.Hour, r.cfg.MaxLifetime)
	if p.Guest != nil && !p.Guest.Expires.IsZero() {
		life = min(life, time.Until(p.Guest.Expires))
	}
	expiry := time.AfterFunc(life, cancel)
	defer expiry.Stop()
	closeDst := context.AfterFunc(ctx, func() { _ = dst.Close() })
	defer closeDst()
	release()
	r.pipeCircuit(t, l, dst)
}

func (r *Relay) deliverTransit(ctx context.Context, target *relaySession, t transitTicket) (io.ReadWriteCloser, error) {
	st, err := target.conn.openServiceStream(ctx, transitDelivery)
	if err != nil {
		return nil, err
	}
	st.Keep()
	stop := context.AfterFunc(ctx, func() { st.Reset(CodeCancel) })
	var ack [1]byte
	_, err = io.ReadFull(st, ack[:])
	r.mu.Lock()
	current := r.nodes[relayNode{target.network, t.node()}] == target
	r.mu.Unlock()
	if !stop() || err != nil || ack[0] != 1 || !current {
		st.Reset(CodeCancel)
		return nil, ErrUnreachable
	}
	return transitLeg{st}, nil
}

func (r *Relay) dialNeighbor(ctx context.Context, t transitTicket) (*transitLink, error) {
	route := r.cfg.Transit.Route
	link, err := route.openLink(ctx, r.cfg.Keypair, &t, true)
	if err != nil {
		return nil, err
	}
	stop := context.AfterFunc(ctx, func() { _ = link.Close() })
	defer stop()
	if link.reply(nil) != nil || link.status() != nil {
		_ = link.Close()
		return nil, ErrUnreachable
	}
	return link, nil
}

func (c Corridor) openLink(ctx context.Context, k Keypair, t *transitTicket, terminal bool) (*transitLink, error) {
	if err := c.check(ctx, terminal); err != nil {
		return nil, err
	}
	endpoint, stage := c.First, transitCaller
	if terminal {
		endpoint, stage = c.Last, transitNeighbor
	}
	url, err := relayNetworkURL(endpoint.URL, c.Network)
	if err != nil {
		return nil, err
	}
	ws, err := wspath.DialProtocol(c.context(ctx), url, transitChunk+16, transitProtocol)
	if err != nil {
		return nil, err
	}
	link, err := linkHandshake(ctx, ws, c, k, stage, t, true)
	if err != nil {
		_ = ws.Close()
	}
	return link, err
}
