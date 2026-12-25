package main

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log"

	"github.com/openvandra/keywire/go/internal/compress"
)

// maxOracleInput bounds each input the oracle reads.
const maxOracleInput = 1 << 20

// oracleResult is what decoding one input gave: the data decoded before
// the end or the refusal, and the rule refused, if any.
type oracleResult struct {
	Refused bool   `json:"refused"`
	Why     string `json:"why,omitempty"`
	Len     int    `json:"len"`
	SHA256  string `json:"sha256"`
}

// inflateOracle reads inputs, each a 4-byte big-endian length and one
// direction of a compressed stream, and writes a JSON line for each, so
// that another implementation's decoder can be compared with this one.
func inflateOracle(in io.Reader, out io.Writer) {
	r := bufio.NewReader(in)
	enc := json.NewEncoder(out)
	var hdr [4]byte
	for {
		if _, err := io.ReadFull(r, hdr[:]); err != nil {
			if err != io.EOF {
				log.Fatal(err)
			}
			return
		}
		n := binary.BigEndian.Uint32(hdr[:])
		if n > maxOracleInput {
			log.Fatal("oracle input too long")
		}
		wire := make([]byte, n)
		if _, err := io.ReadFull(r, wire); err != nil {
			log.Fatal(err)
		}
		var res oracleResult
		data, err := io.ReadAll(compress.NewReader(bytes.NewReader(wire)))
		if err != nil {
			var ce *compress.CorruptError
			if !errors.As(err, &ce) {
				log.Fatal(err)
			}
			res.Refused, res.Why = true, ce.Why
		}
		sum := sha256.Sum256(data)
		res.Len, res.SHA256 = len(data), hex.EncodeToString(sum[:])
		if err := enc.Encode(res); err != nil {
			log.Fatal(err)
		}
	}
}

// deflateOracleRun encodes messages read from stdin, each a 4-byte
// big-endian length and the message, as deflate blocks of one stream
// direction, and writes each block as a line of hex. A length with its
// top bit set first resets the encoder with the last 32 KiB of what it
// encoded as dictionary, as an encoder taken back after a handoff is; one
// with the next bit set has the block made with the fast path.
func deflateOracleRun(in io.Reader, out io.Writer) {
	r := bufio.NewReader(in)
	w := bufio.NewWriter(out)
	defer func() { _ = w.Flush() }()
	e := compress.NewEncoder()
	var sent []byte
	var hdr [4]byte
	for {
		if _, err := io.ReadFull(r, hdr[:]); err != nil {
			if err != io.EOF {
				log.Fatal(err)
			}
			return
		}
		n := binary.BigEndian.Uint32(hdr[:])
		if n&(1<<31) != 0 {
			e.Reset(sent)
			n &^= 1 << 31
		}
		appendBlock := e.AppendDeflate
		if n&(1<<30) != 0 {
			appendBlock = e.AppendDeflateFast
			n &^= 1 << 30
		}
		if n == 0 || n > compress.MaxBlock {
			log.Fatal("oracle message of 1 to 65536 bytes")
		}
		msg := make([]byte, n)
		if _, err := io.ReadFull(r, msg); err != nil {
			log.Fatal(err)
		}
		block, err := appendBlock(nil, msg)
		if err != nil {
			log.Fatal(err)
		}
		sent = append(sent, msg...)
		if len(sent) > 2*compress.Window {
			sent = append(sent[:0], sent[len(sent)-compress.Window:]...)
		}
		_, _ = w.WriteString(hex.EncodeToString(block) + "\n")
	}
}
