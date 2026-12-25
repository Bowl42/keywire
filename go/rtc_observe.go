package keywire

import (
	"context"

	"github.com/openvandra/keywire/go/internal/mux"
	"github.com/openvandra/keywire/go/observe"
	"github.com/pion/webrtc/v4"
)

type rtcObservation struct {
	failure error

	stage  string
	mapped bool
	pc     *webrtc.PeerConnection
}

func (o *rtcObservation) attrs() []observe.Attr {
	attrs := []observe.Attr{observe.MS("stage", o.stage), observe.B("mapped", o.mapped)}
	if o.pc != nil && o.pc.SCTP() != nil && o.pc.SCTP().Transport() != nil {
		pair, err := o.pc.SCTP().Transport().ICETransport().GetSelectedCandidatePair()
		if err == nil && pair != nil {
			attrs = append(attrs, observe.MS("candidate_local", pair.Local.Typ.String()), observe.MS("candidate_remote", pair.Remote.Typ.String()))
		}
	}
	return attrs
}

func (n *Network) refuseRTCObserved(c *Conn, st *mux.Stream, class observe.Class) {
	_, end := n.cfg.Observer.Start(context.Background(), observe.Op{Name: "keywire.rtc", Root: true, Attrs: []observe.Attr{observe.S("peer", c.peer.Key.String()), observe.S("conn", c.connAttr()), observe.MS("side", "answer")}})
	defer end(observe.End{Class: class})
	st.Reset(CodeCancel)
}
