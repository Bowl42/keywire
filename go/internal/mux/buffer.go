package mux

import "sync"

const chunkSize = 16 << 10

var chunks = sync.Pool{New: func() any { return new([chunkSize]byte) }}

// buffer is a byte queue made of pooled fixed-size chunks, so streaming
// through it allocates nothing in steady state and an idle stream holds no
// chunks.
type buffer struct {
	chunks queue[*[chunkSize]byte]
	head   int // read offset in the first chunk
	tail   int // write offset in the last chunk
	size   int
}

func (b *buffer) Len() int { return b.size }

func (b *buffer) Write(p []byte) {
	for len(p) > 0 {
		if b.chunks.Len() == 0 || b.tail == chunkSize {
			b.chunks.Push(chunks.Get().(*[chunkSize]byte))
			b.tail = 0
		}
		n := copy(b.chunks.Back()[b.tail:], p)
		b.tail += n
		b.size += n
		p = p[n:]
	}
}

// end is where the data in the first chunk ends.
func (b *buffer) end() int {
	if b.chunks.Len() == 1 {
		return b.tail
	}
	return chunkSize
}

// Peek returns up to n contiguous bytes from the front without consuming.
func (b *buffer) Peek(n int) []byte {
	if b.size == 0 {
		return nil
	}
	return b.chunks.Front()[b.head:min(b.end(), b.head+n)]
}

func (b *buffer) Discard(n int) {
	for n > 0 {
		end := b.end()
		k := min(n, end-b.head)
		b.head += k
		b.size -= k
		n -= k
		if b.head == end {
			b.releaseFront()
		}
	}
}

func (b *buffer) Read(p []byte) int {
	total := 0
	for len(p) > 0 && b.size > 0 {
		k := copy(p, b.Peek(len(p)))
		b.Discard(k)
		p = p[k:]
		total += k
	}
	return total
}

func (b *buffer) Reset() {
	for b.chunks.Len() > 0 {
		b.releaseFront()
	}
	b.size = 0
}

func (b *buffer) releaseFront() {
	chunks.Put(b.chunks.Pop())
	b.head = 0
	if b.chunks.Len() == 0 {
		b.tail = 0
	}
}
