package keywire

import (
	"context"
	"errors"
	"time"

	"github.com/openvandra/keywire/go/internal/mux"
	"github.com/openvandra/keywire/go/internal/roster"
	"github.com/openvandra/keywire/go/internal/strictpb"
	"github.com/openvandra/keywire/go/internal/wirepb"
)

func inviteMessage(domain string, hash []byte, id [32]byte) []byte {
	b := append([]byte(domain), 0)
	b = append(b, hash...)
	return append(b, id[:]...)
}

func (n *Network) serveInvite(c *Conn, st *mux.Stream) {
	ctx, cancel := context.WithTimeout(context.Background(), serviceTimeout)
	defer cancel()
	go func() {
		select {
		case <-c.Done():
			cancel()
		case <-ctx.Done():
		}
	}()
	stop := context.AfterFunc(ctx, func() { st.Reset(CodeCancel) })
	defer stop()
	var request wirepb.InviteAccept
	if readInviteFrame(st, &request) != nil {
		st.Reset(CodeCancel)
		return
	}
	share, err := n.acceptInvite(ctx, c, &request)
	response := &wirepb.InviteAccepted{Status: wirepb.InviteStatus_INVITE_STATUS_REFUSED}
	switch {
	case err == nil:
		response.Status, response.Share = wirepb.InviteStatus_INVITE_STATUS_ACCEPTED, share
	case errors.Is(err, ErrBusy):
		response.Status = wirepb.InviteStatus_INVITE_STATUS_BUSY
	}
	if writeInviteFrame(st, response) != nil {
		st.Reset(CodeCancel)
		return
	}
	_ = st.CloseWrite()
}

func (n *Network) acceptInvite(ctx context.Context, c *Conn, request *wirepb.InviteAccept) (*wirepb.Token, error) {
	now := time.Now()
	token, err := verifyToken(request.Invite, n.cfg.Network, now, n.cfg.Domain)
	node, ok := n.cfg.Roster.NodeOf(n.cfg.Keypair.Public)
	g := c.peer.Grantee()
	if err != nil || token.Kind != TokenInvite || !ok || token.Node != node ||
		!roster.VerifyBytes([32]byte(token.InviteKey), request.Signature, inviteMessage(n.cfg.Domain.String()+" invite v1", c.hash, g.ID)) {
		return nil, ErrRefused
	}
	if len(request.Data) > MaxInviteData {
		return nil, ErrRefused
	}
	var name string
	if len(request.NameRecords) != 0 {
		if name, ok = provenName(c.peer.Guest, request.NameRecords, now, n.cfg.Domain); !ok {
			return nil, ErrRefused
		}
	}
	n.mu.Lock()
	if n.inviteBusy[token.Share] || len(n.inviteBusy) >= n.cfg.Limits.GuestConns {
		n.mu.Unlock()
		if n.cfg.Observer != nil {
			n.limitObserved("GuestConns", c.peer.Key)
		}
		return nil, ErrBusy
	}
	n.inviteBusy[token.Share] = true
	n.mu.Unlock()
	defer func() { n.mu.Lock(); delete(n.inviteBusy, token.Share); n.mu.Unlock() }()
	share, err := n.cfg.Guests.Accept(ctx, AcceptRequest{Share: token.Share, InviteKey: token.InviteKey, Grant: token.Grant, Grantee: g, Data: request.Data, Device: c.peer.Key, NetworkName: name})
	if err != nil {
		return nil, err
	}
	verified, err := VerifyToken(share, n.cfg.Network, time.Now(), n.cfg.Domain)
	if err != nil || verified.Kind != TokenShare || verified.Node != node || verified.Grantee != g || verified.Share != token.Share {
		return nil, ErrRefused
	}
	var wire wirepb.Token
	if strictpb.Unmarshal(share, &wire) != nil {
		return nil, ErrRefused
	}
	return &wire, nil
}
