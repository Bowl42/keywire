package main

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"math/rand/v2"
	"strconv"
	"strings"
	"sync"

	keywire "github.com/openvandra/keywire/go"
)

// burstPrefix, as the first data of a stream to the echo Node, asks for a
// burst instead of an echo: after it come the total, in decimal, and a
// newline. The Node then writes about that many bytes of 1 KiB records,
// each with its 4-byte length and its own write, as a log read or a
// collection sync sends them, and closes its side.
const burstPrefix = "keywire-burst "

// drainPrefix, as the first data of a stream to the echo Node, asks it to
// read the stream to its end and answer with the bytes it read after the
// prefix, in decimal: so a device times a burst it sends.
const drainPrefix = "keywire-drain\n"

// echoOrBurst echoes st, sends a burst if its first data asks for one, or
// drains it.
func echoOrBurst(st *keywire.Stream) {
	defer func() { _ = st.CloseWrite() }()
	buf := make([]byte, 32<<10)
	n, err := st.Read(buf)
	first := buf[:n]
	if rest, ok := bytes.CutPrefix(first, []byte(burstPrefix)); ok {
		total, err := strconv.Atoi(strings.TrimSpace(string(rest)))
		if err != nil || total <= 0 || total > 1<<30 {
			return
		}
		for _, m := range cachedRecords(total) {
			if _, err := st.Write(m); err != nil {
				return
			}
		}
		return
	}
	if rest, ok := bytes.CutPrefix(first, []byte(drainPrefix)); ok {
		read := len(rest)
		for err == nil {
			n, err = st.Read(buf)
			read += n
		}
		if err == io.EOF {
			_, _ = st.Write([]byte(strconv.Itoa(read)))
		}
		return
	}
	if n > 0 {
		if _, err := st.Write(first); err != nil {
			return
		}
	}
	if err != nil {
		return
	}
	_, _ = io.Copy(st, st)
}

// The records of the last burst asked for, kept so that a burst times
// sending them, not making them.
var (
	burstMu    sync.Mutex
	burstTotal int
	burstMsgs  [][]byte
)

// cachedRecords returns burstRecords(total), made once for the last total.
func cachedRecords(total int) [][]byte {
	burstMu.Lock()
	defer burstMu.Unlock()
	if total != burstTotal {
		burstTotal, burstMsgs = total, burstRecords(total)
	}
	return burstMsgs
}

// burstRecords returns about total bytes of log-like JSON records of
// about 1 KiB each (go/compress_bench_test.go writes the same).
func burstRecords(total int) [][]byte {
	words := strings.Fields(`the a to of and in is it that for on with as this be are you function return error value file line test go type string int data stream message chunk buffer read write open close config limit default window session peer key node relay path frame record handler context result status request response json proto field index count size bytes`)
	r := rand.New(rand.NewPCG(7, 7))
	z := rand.NewZipf(r, 1.2, 2, uint64(len(words)-1))
	var msgs [][]byte
	for size, seq := 0, 0; size < total; seq++ {
		var text strings.Builder
		for n := 700 + r.IntN(500); text.Len() < n; {
			text.WriteString(words[z.Uint64()])
			text.WriteByte(' ')
		}
		body := fmt.Appendf(nil, `{"seq":%d,"ts":%d,"kind":"entry","author":"%08x","text":%q}`, seq, 1700000000000+seq*37, r.Uint32()%64, text.String())
		m := binary.BigEndian.AppendUint32(nil, uint32(len(body)))
		m = append(m, body...)
		msgs = append(msgs, m)
		size += len(m)
	}
	return msgs
}
