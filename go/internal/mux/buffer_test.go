package mux

import (
	"bytes"
	"math/rand/v2"
	"testing"
)

func TestBufferMatchesBytesBuffer(t *testing.T) {
	r := rand.New(rand.NewPCG(1, 2))
	var b buffer
	var want bytes.Buffer
	for i := range 2000 {
		if r.IntN(2) == 0 {
			p := make([]byte, r.IntN(3*chunkSize))
			for j := range p {
				p[j] = byte(i + j)
			}
			b.Write(p)
			want.Write(p)
		} else {
			n := r.IntN(3 * chunkSize)
			got := make([]byte, n)
			got = got[:b.Read(got)]
			if !bytes.Equal(got, want.Next(n)) {
				t.Fatalf("step %d: read mismatch", i)
			}
		}
		if b.Len() != want.Len() {
			t.Fatalf("step %d: len %d, want %d", i, b.Len(), want.Len())
		}
	}
	b.Reset()
	if b.Len() != 0 || b.chunks.Len() != 0 {
		t.Fatal("reset left data")
	}
}
