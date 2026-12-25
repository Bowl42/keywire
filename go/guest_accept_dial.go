package keywire

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/openvandra/keywire/go/internal/strictpb"
	"github.com/openvandra/keywire/go/internal/wirepb"
)

// AcceptInvite redeems invite, with the private half of its invite key, on a
// guest connection made without a share, and returns the share token. data
// is what the application has the guest bring, at most MaxInviteData bytes;
// the Node hands it to its Guests.Accept. nameRecords, from a Network guest
// only, prove its Network's name: Roster.NameProof(key, MaxNameRecords)
// gives them, and the Node hands the name to Guests.Accept as
// AcceptRequest.NetworkName, refusing the redemption if they do not prove
// it. None for no name.
func (c *Conn) AcceptInvite(ctx context.Context, invite []byte, inviteKey ed25519.PrivateKey, data []byte, nameRecords [][]byte) ([]byte, error) {
	if len(inviteKey) != ed25519.PrivateKeySize || len(data) > MaxInviteData || !c.guestLink || !validNameRecords(c.guestGrantee, nameRecords) || c.inviteAttempt.Swap(true) {
		return nil, ErrRefused
	}
	verified, err := VerifyToken(invite, c.guestServingNetwork, time.Now(), c.domain)
	if err != nil || verified.Kind != TokenInvite || verified.NodeKey != c.peer.Key || !bytes.Equal(inviteKey[32:], verified.InviteKey) {
		return nil, ErrRefused
	}
	var wire wirepb.Token
	if len(invite) > maxInviteFrame || strictpb.Unmarshal(invite, &wire) != nil {
		return nil, ErrRefused
	}
	signature := ed25519.Sign(inviteKey, inviteMessage(c.domain.String()+" invite v1", c.hash, c.guestGrantee.ID))
	st, err := c.openServiceStream(ctx, 4)
	if err != nil {
		return nil, err
	}
	defer st.Reset(CodeCancel)
	stop := context.AfterFunc(ctx, func() { st.Reset(CodeCancel) })
	defer stop()
	request := &wirepb.InviteAccept{Invite: &wire, Signature: signature, NameRecords: nameRecords, Data: data}
	if err := writeInviteFrame(st, request); err != nil {
		return nil, err
	}
	var response wirepb.InviteAccepted
	if err := readInviteFrame(st, &response); err != nil {
		return nil, err
	}
	switch response.Status {
	case wirepb.InviteStatus_INVITE_STATUS_ACCEPTED:
		if response.Share == nil {
			return nil, ErrRefused
		}
		encoded, err := proto.Marshal(response.Share)
		if err != nil {
			return nil, err
		}
		share, err := VerifyToken(encoded, c.guestServingNetwork, time.Now(), c.domain)
		if err != nil || share.Kind != TokenShare || share.NodeKey != c.peer.Key || share.Node != verified.Node || share.Grantee != c.guestGrantee || share.Share != verified.Share {
			return nil, ErrRefused
		}
		return encoded, nil
	case wirepb.InviteStatus_INVITE_STATUS_BUSY:
		return nil, ErrBusy
	default:
		return nil, ErrRefused
	}
}
