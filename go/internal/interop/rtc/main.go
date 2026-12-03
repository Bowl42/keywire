// Command rtc is a WebRTC data-channel peer for cross-implementation tests.
// It exchanges one JSON SDP string per line on standard input and output,
// prints READY once the channel opens, and echoes each binary message.
package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"sync"
	"time"

	"github.com/pion/webrtc/v4"
)

var prepareStream func(string) (func(context.Context, *webrtc.PeerConnection, *webrtc.DataChannel) error, error)

const maxSDP = 16 << 10
const maxWireMessage = 65537
const maxSignalLine = 6*maxSDP + 3

func readSDP(ctx context.Context) (string, error) {
	type result struct {
		text string
		err  error
	}
	results := make(chan result, 1)
	go func() {
		scanner := bufio.NewScanner(os.Stdin)
		scanner.Buffer(make([]byte, maxSignalLine), maxSignalLine)
		if !scanner.Scan() {
			err := scanner.Err()
			if err == nil {
				err = errors.New("missing session description")
			}
			results <- result{err: err}
			return
		}
		var sdp string
		if err := json.Unmarshal(scanner.Bytes(), &sdp); err != nil {
			results <- result{err: err}
			return
		}
		if len(sdp) > maxSDP {
			results <- result{err: errors.New("session description exceeds limit")}
			return
		}
		results <- result{text: sdp}
	}()
	select {
	case <-ctx.Done():
		return "", ctx.Err()
	case r := <-results:
		return r.text, r.err
	}
}

func writeSDP(sdp string) error {
	if len(sdp) > maxSDP {
		return errors.New("session description exceeds limit")
	}
	b, err := json.Marshal(sdp)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintln(os.Stdout, string(b))
	return err
}

func gather(ctx context.Context, pc *webrtc.PeerConnection, description webrtc.SessionDescription) error {
	done := webrtc.GatheringCompletePromise(pc)
	reflexive := make(chan struct{})
	var once sync.Once
	pc.OnICECandidate(func(c *webrtc.ICECandidate) {
		if c != nil && c.Typ == webrtc.ICECandidateTypeSrflx {
			once.Do(func() { close(reflexive) })
		}
	})
	if err := pc.SetLocalDescription(description); err != nil {
		return err
	}
	deadline := time.Now().Add(2 * time.Second)
	timer := time.NewTimer(time.Until(deadline))
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-done:
			return nil
		case <-timer.C:
			return nil
		case <-reflexive:
			reflexive = nil
			timer.Reset(min(time.Until(deadline), 250*time.Millisecond))
		}
	}
}

func run(ctx context.Context, role string) error {
	var stream func(context.Context, *webrtc.PeerConnection, *webrtc.DataChannel) error
	if role == "stream-offer" || role == "stream-answer" {
		if prepareStream == nil {
			return errors.New("stream support requires the interop build tag")
		}
		var err error
		stream, err = prepareStream(role)
		if err != nil {
			return err
		}
		role = role[len("stream-"):]
	}
	if role != "offer" && role != "answer" {
		return errors.New("usage: rtc offer|answer")
	}
	setup, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	var settings webrtc.SettingEngine
	settings.SetIncludeLoopbackCandidate(true)
	settings.DetachDataChannels()
	settings.EnableDataChannelBlockWrite(true)
	settings.SetSCTPMaxMessageSize(maxWireMessage)
	settings.SetNetworkTypes([]webrtc.NetworkType{webrtc.NetworkTypeUDP4, webrtc.NetworkTypeUDP6})
	settings.SetICEMaxBindingRequests(50)
	settings.SetIPFilter(func(ip net.IP) bool { return !ip.IsLinkLocalUnicast() })
	pc, err := webrtc.NewAPI(webrtc.WithSettingEngine(settings)).NewPeerConnection(webrtc.Configuration{})
	if err != nil {
		return err
	}
	defer pc.Close()
	negotiated, id := true, uint16(0)
	dc, err := pc.CreateDataChannel("keywire", &webrtc.DataChannelInit{Negotiated: &negotiated, ID: &id})
	if err != nil {
		return err
	}
	opened := make(chan struct{})
	done := make(chan error, 1)
	dc.OnOpen(func() { close(opened) })
	dc.OnClose(func() {
		select {
		case done <- nil:
		default:
		}
	})
	dc.OnError(func(err error) {
		select {
		case done <- err:
		default:
		}
	})

	if role == "offer" {
		description, err := pc.CreateOffer(nil)
		if err != nil {
			return err
		}
		if err := gather(setup, pc, description); err != nil {
			return err
		}
		if err := writeSDP(pc.LocalDescription().SDP); err != nil {
			return err
		}
		answer, err := readSDP(setup)
		if err != nil {
			return err
		}
		if err := pc.SetRemoteDescription(webrtc.SessionDescription{Type: webrtc.SDPTypeAnswer, SDP: answer}); err != nil {
			return err
		}
	} else {
		offer, err := readSDP(setup)
		if err != nil {
			return err
		}
		if err := pc.SetRemoteDescription(webrtc.SessionDescription{Type: webrtc.SDPTypeOffer, SDP: offer}); err != nil {
			return err
		}
		description, err := pc.CreateAnswer(nil)
		if err != nil {
			return err
		}
		if err := gather(setup, pc, description); err != nil {
			return err
		}
		if err := writeSDP(pc.LocalDescription().SDP); err != nil {
			return err
		}
	}
	select {
	case <-setup.Done():
		return setup.Err()
	case err := <-done:
		if err == nil {
			return errors.New("channel closed before opening")
		}
		return err
	case <-opened:
	}
	if stream != nil {
		return stream(ctx, pc, dc)
	}
	raw, err := dc.Detach()
	if err != nil {
		return err
	}
	defer raw.Close()
	stop := context.AfterFunc(ctx, func() { _ = pc.Close() })
	defer stop()
	if _, err := fmt.Fprintln(os.Stdout, "READY"); err != nil {
		return err
	}
	buffer := make([]byte, maxWireMessage)
	for {
		n, text, err := raw.ReadDataChannel(buffer)
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if errors.Is(err, io.EOF) {
				return nil
			}
			return err
		}
		if text {
			return errors.New("invalid data channel message")
		}
		if _, err := raw.Write(buffer[:n]); err != nil {
			return err
		}
	}
}
func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: rtc offer|answer")
		os.Exit(2)
	}
	if err := run(context.Background(), os.Args[1]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
