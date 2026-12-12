package keywire

import (
	"context"
	"encoding/binary"
	"net"
	"testing"
	"time"
)

func TestNestedPathRejectsOversizeBeforeAllocation(t *testing.T) {
	reads := map[string]func(p nestedPath, get func() []byte) error{
		"ReadInto": func(p nestedPath, get func() []byte) error {
			_, err := p.ReadInto(context.Background(), nil)
			return err
		},
		"ReadPooled": func(p nestedPath, get func() []byte) error {
			_, err := p.ReadPooled(context.Background(), get)
			return err
		},
	}
	for name, read := range reads {
		for _, length := range []uint32{transitChunk - 4 + 1, transitChunk, maxWireMessage, 1<<32 - 1} {
			t.Run(name, func(t *testing.T) {
				a, b := net.Pipe()
				defer func() { _ = a.Close(); _ = b.Close() }()
				_ = a.SetDeadline(time.Now().Add(5 * time.Second))
				_ = b.SetDeadline(time.Now().Add(5 * time.Second))
				go func() {
					var h [4]byte
					binary.BigEndian.PutUint32(h[:], length)
					_, _ = a.Write(h[:])
				}()
				allocated := false
				err := read(nestedPath{newFramedStream(b)}, func() []byte { allocated = true; return nil })
				if err == nil || allocated {
					t.Fatal(length, err, allocated)
				}
			})
		}
	}
}
