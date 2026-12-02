package main

import (
	"bufio"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"os"

	"github.com/hashicorp/mdns"
	"github.com/miekg/dns"
)

func readPacket(r io.Reader) ([]byte, error) {
	var size uint16
	if err := binary.Read(r, binary.BigEndian, &size); err != nil {
		return nil, err
	}
	b := make([]byte, size)
	_, err := io.ReadFull(r, b)
	return b, err
}
func run() error {
	fields := []string{"v=1", "net=0101010101010101010101010101010101010101010101010101010101010101", "key=0202020202020202020202020202020202020202020202020202020202020202", "path=/knock", "addrs=192.168.1.20,10.0.0.5", "name=Synthetic Node’s", "network=Synthetic home"}
	zone, err := mdns.NewMDNSService("kw-0202020202020202", "_example._tcp", "", "kw-0202020202020202.local.", 7878, []net.IP{net.IPv4(192, 168, 1, 20), net.IPv4(10, 0, 0, 5)}, fields)
	if err != nil {
		return err
	}
	r := bufio.NewReader(os.Stdin)
	for {
		input, err := readPacket(r)
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		var q dns.Msg
		if err := q.Unpack(input); err != nil {
			return err
		}
		for which := 0; which < 2; which++ {
			packed, err := readPacket(r)
			if err != nil {
				return err
			}
			var expected []dns.RR
			for _, question := range q.Question {
				unicast := question.Qclass&0x8000 != 0
				if unicast == (which == 1) {
					expected = append(expected, zone.Records(question)...)
				}
			}
			if len(expected) == 0 {
				if len(packed) != 0 {
					return fmt.Errorf("unexpected answer")
				}
				continue
			}
			var response dns.Msg
			if err := response.Unpack(packed); err != nil {
				return err
			}
			id := uint16(0)
			if which == 1 {
				id = q.Id
			}
			if response.Id != id || !response.Response || !response.Authoritative || len(response.Answer) != len(expected) {
				return fmt.Errorf("invalid response header")
			}
			for i, want := range expected {
				if response.Answer[i].String() != want.String() {
					return fmt.Errorf("record %d: got %s, want %s", i, response.Answer[i], want)
				}
			}
		}
	}
}
func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
