package main

import (
	"fmt"
	"io"
	"net"
	"os"

	"github.com/hashicorp/mdns"
	"github.com/miekg/dns"
)

func run() error {
	input, err := io.ReadAll(io.LimitReader(os.Stdin, 65536))
	if err != nil {
		return err
	}
	var incoming dns.Msg
	if err := incoming.Unpack(input); err != nil {
		return err
	}
	const service = "_example._tcp.local."
	const instance = "kw-0202020202020202._example._tcp.local."
	const host = "kw-0202020202020202.local."
	var ptr, srv, txt, addr bool
	for _, answer := range incoming.Answer {
		if answer.Header().Class != dns.ClassINET || answer.Header().Ttl != 120 {
			return fmt.Errorf("Rust advertisement has invalid record class or TTL")
		}
		switch value := answer.(type) {
		case *dns.PTR:
			ptr = value.Hdr.Name == service && value.Ptr == instance
		case *dns.SRV:
			srv = value.Hdr.Name == instance && value.Target == host && value.Port == 7878 &&
				value.Priority == 10 && value.Weight == 1
		case *dns.TXT:
			txt = value.Hdr.Name == instance && len(value.Txt) == 7 &&
				value.Txt[0] == "v=1" &&
				value.Txt[1] == "net=0101010101010101010101010101010101010101010101010101010101010101" &&
				value.Txt[2] == "key=0202020202020202020202020202020202020202020202020202020202020202" &&
				value.Txt[3] == "path=/knock" && value.Txt[4] == "addrs=192.168.1.20,10.0.0.5" &&
				value.Txt[6] == "network=Synthetic home"
		case *dns.A:
			addr = addr || value.Hdr.Name == host && value.A.Equal(net.IPv4(10, 0, 0, 5))
		}
	}
	if !incoming.Response || !ptr || !srv || !txt || !addr {
		return fmt.Errorf("Rust advertisement has invalid DNS records")
	}
	fields := []string{
		"v=1",
		"net=0101010101010101010101010101010101010101010101010101010101010101",
		"key=0202020202020202020202020202020202020202020202020202020202020202",
		"path=/knock", "addrs=192.168.1.20,10.0.0.5", "name=Synthetic Node’s", "network=Synthetic home",
	}
	zone, err := mdns.NewMDNSService("kw-0202020202020202", "_example._tcp", "", host, 7878,
		[]net.IP{net.IPv4(192, 168, 1, 20), net.IPv4(10, 0, 0, 5)}, fields)
	if err != nil {
		return err
	}
	reply := dns.Msg{MsgHdr: dns.MsgHdr{Response: true, Authoritative: true}}
	reply.Answer = zone.Records(dns.Question{Name: service, Qtype: dns.TypePTR, Qclass: dns.ClassINET})
	packed, err := reply.Pack()
	if err != nil {
		return err
	}
	_, err = os.Stdout.Write(packed)
	return err
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
