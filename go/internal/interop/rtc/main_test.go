package main

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"testing"
	"time"

	"github.com/pion/webrtc/v4"
)

func TestHelperProcess(t *testing.T) {
	role := os.Getenv("KEYWIRE_RTC_HELPER_ROLE")
	if role == "" {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if err := run(ctx, role); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	os.Exit(0)
}

func TestNegotiatedChannelEcho(t *testing.T) {
	for _, role := range []string{"offer", "answer"} {
		t.Run(role, func(t *testing.T) { testEcho(t, role, false) })
	}
}

func TestRejectsText(t *testing.T) {
	testEcho(t, "answer", true)
}

func testEcho(t *testing.T, role string, text bool) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestHelperProcess$")
	cmd.Env = append(os.Environ(), "KEYWIRE_RTC_HELPER_ROLE="+role)
	cmd.Stderr = os.Stderr
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cmd.Process.Kill(); _ = cmd.Wait() }()
	reader := bufio.NewReaderSize(stdout, maxSignalLine)
	read := func() string {
		t.Helper()
		line, err := reader.ReadString('\n')
		if err != nil {
			t.Fatal(err)
		}
		var value string
		if err := json.Unmarshal([]byte(line), &value); err != nil {
			t.Fatal(err)
		}
		return value
	}
	write := func(s string) {
		t.Helper()
		data, err := json.Marshal(s)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := fmt.Fprintln(stdin, string(data)); err != nil {
			t.Fatal(err)
		}
	}
	var settings webrtc.SettingEngine
	settings.SetSCTPMaxMessageSize(maxWireMessage)
	pc, err := webrtc.NewAPI(webrtc.WithSettingEngine(settings)).NewPeerConnection(webrtc.Configuration{})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = pc.Close() }()
	negotiated, id := true, uint16(0)
	dc, err := pc.CreateDataChannel("keywire", &webrtc.DataChannelInit{Negotiated: &negotiated, ID: &id})
	if err != nil {
		t.Fatal(err)
	}
	opened := make(chan struct{})
	received := make(chan []byte, 1)
	dc.OnOpen(func() { close(opened) })
	dc.OnMessage(func(m webrtc.DataChannelMessage) {
		select {
		case received <- m.Data:
		default:
		}
	})
	if role == "offer" {
		remote := read()
		if err := pc.SetRemoteDescription(webrtc.SessionDescription{Type: webrtc.SDPTypeOffer, SDP: remote}); err != nil {
			t.Fatal(err)
		}
		description, err := pc.CreateAnswer(nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := gather(ctx, pc, description); err != nil {
			t.Fatal(err)
		}
		write(pc.LocalDescription().SDP)
	} else {
		description, err := pc.CreateOffer(nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := gather(ctx, pc, description); err != nil {
			t.Fatal(err)
		}
		write(pc.LocalDescription().SDP)
		remote := read()
		if err := pc.SetRemoteDescription(webrtc.SessionDescription{Type: webrtc.SDPTypeAnswer, SDP: remote}); err != nil {
			t.Fatal(err)
		}
	}
	select {
	case <-opened:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	line, err := reader.ReadString('\n')
	if err != nil || line != "READY\n" {
		t.Fatalf("ready %q: %v", line, err)
	}
	if text {
		if err := dc.SendText("text"); err != nil {
			t.Fatal(err)
		}
		wait := make(chan error, 1)
		go func() { wait <- cmd.Wait() }()
		select {
		case err := <-wait:
			if err == nil {
				t.Fatal("helper accepted a text message")
			}
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
		return
	}
	payload := make([]byte, maxWireMessage)
	for i := range payload {
		payload[i] = byte(i)
	}
	if err := dc.Send(payload); err != nil {
		t.Fatal(err)
	}
	select {
	case got := <-received:
		if len(got) != len(payload) {
			t.Fatalf("got %d bytes, want %d", len(got), len(payload))
		}
		for i := range got {
			if got[i] != payload[i] {
				t.Fatalf("byte %d differs", i)
			}
		}
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	_ = stdin.Close()
}
