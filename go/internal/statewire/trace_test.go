package statewire

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"testing"

	"github.com/openvandra/keywire/go/internal/statepb"
	"github.com/openvandra/keywire/go/observe"
)

type traceVector struct {
	Why, Hex, Side, Parent, State, Request string
	// As is what a valid Hex carrying undeclared fields decodes as.
	As      string `json:"as"`
	MaxRead int
}

// traceReadLimit detects even an attempted read past the refusal boundary.
type traceReadLimit struct {
	r    io.Reader
	left int
	past bool
}

func (r *traceReadLimit) Read(b []byte) (int, error) {
	if r.left == 0 {
		r.past = true
		return 0, io.ErrUnexpectedEOF
	}
	if len(b) > r.left {
		r.past = true
		return 0, io.ErrUnexpectedEOF
	}
	n, err := r.r.Read(b)
	r.left -= n
	return n, err
}

type traceVectors struct {
	Bound, PageEntries, MaxCollections int
	Valid, Refused                     []traceVector
}

func readTraceVectors(t *testing.T) traceVectors {
	t.Helper()
	b, err := os.ReadFile("../../../testdata/vectors/state/trace.json")
	if err != nil {
		t.Fatal(err)
	}
	var v traceVectors
	if err = json.Unmarshal(b, &v); err != nil {
		t.Fatal(err)
	}
	return v
}

// traceDecoded reads a trace sequence as a responder or opener does and
// returns the messages it decoded, an opener's trace and request among
// them.
func traceDecoded(r *Reader, side string) (decoded []*statepb.Envelope, err error) {
	defer func() {
		if err != nil {
			decoded = nil
		}
	}()
	err = traceRead(r, side, func(e *statepb.Envelope) { decoded = append(decoded, e) })
	return decoded, err
}

func traceRead(r *Reader, side string, got func(*statepb.Envelope)) error {
	if side == "responder" {
		for {
			e, _, err := r.Read()
			if err != nil {
				return err
			}
			if e.GetTrace() != nil {
				return ErrMalformed
			}
		}
	}
	h, err := r.ReadHead(testMaxName, VersionRequired)
	if err != nil {
		return err
	}
	if h.Version != Version {
		return ErrMalformed
	}
	if h.Body == BodyTrace {
		e, err := h.Rest()
		if err != nil {
			return err
		}
		got(e)
		if err = observe.CheckTrace(observe.TraceContext{Parent: e.GetTrace().GetParent(), State: e.GetTrace().GetState()}); err != nil {
			return err
		}
		h, err = r.ReadHead(testMaxName, VersionForbidden)
		if err != nil {
			return err
		}
	}
	if h.Body < 2 || h.Body > 12 {
		return ErrMalformed
	}
	e, err := h.Rest()
	if err != nil {
		return err
	}
	got(e)
	for {
		e, _, err := r.Read()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		if e.GetTrace() != nil {
			return ErrMalformed
		}
	}
}
func TestTraceVectors(t *testing.T) {
	v := readTraceVectors(t)
	for _, group := range []struct {
		valid bool
		cases []traceVector
	}{{true, v.Valid}, {false, v.Refused}} {
		for _, tc := range group.cases {
			t.Run(tc.Why, func(t *testing.T) {
				b, err := hex.DecodeString(tc.Hex)
				if err != nil {
					t.Fatal(err)
				}
				var source io.Reader = bytes.NewReader(b)
				var limit *traceReadLimit
				if tc.MaxRead != 0 {
					limit = &traceReadLimit{r: source, left: tc.MaxRead}
					source = limit
				}
				cr := &counting{r: source}
				r := NewReader(cr, v.Bound, NewDecoder(Counts{v.PageEntries, v.MaxCollections}))
				decoded, err := traceDecoded(r, tc.Side)
				if (err == nil) != group.valid {
					t.Fatalf("accepted=%v, error=%v", group.valid, err)
				}
				if tc.MaxRead != 0 && (cr.n > tc.MaxRead || cap(r.buf) != 0 || limit.past) {
					t.Fatalf("read %d, allocated frame %d", cr.n, cap(r.buf))
				}
				if group.valid {
					request := &statepb.Envelope{Body: &statepb.Envelope_Info{Info: &statepb.InfoRequest{}}}
					if tc.Request == "sync_open" {
						request = &statepb.Envelope{Body: &statepb.Envelope_SyncOpen{SyncOpen: &statepb.SyncSummary{}}}
					}
					expected := append(Encode(&statepb.Envelope{Version: Version, Body: &statepb.Envelope_Trace{Trace: &statepb.TraceContext{Parent: tc.Parent, State: tc.State}}}), Encode(request)...)
					want := b
					if tc.As != "" {
						want, _ = hex.DecodeString(tc.As)
					}
					if !bytes.Equal(want, expected) {
						t.Fatal("trace encoding differs")
					}
					// What was decoded, written again, is that sequence:
					// nothing undeclared kept, nothing changed.
					var again []byte
					for _, e := range decoded {
						again = append(again, Encode(e)...)
					}
					if !bytes.Equal(again, want) {
						t.Fatalf("decoded as %x, want %x", again, want)
					}
				}
			})
		}
	}
}
func TestTraceHeadDefersPayloadWithoutVersion(t *testing.T) {
	e := &statepb.Envelope{Body: &statepb.Envelope_Command{Command: &statepb.Command{Id: bytes.Repeat([]byte{1}, 16), Name: "run", Payload: bytes.Repeat([]byte{2}, 1024)}}}
	b := Encode(e)
	cr := &counting{r: bytes.NewReader(b)}
	r := NewReader(cr, 4096, NewDecoder(testCounts))
	h, err := r.ReadHead(64, VersionForbidden)
	if err != nil {
		t.Fatal(err)
	}
	if !h.Deferred() || h.Payload != 1024 || cr.n != len(b)-1024 {
		t.Fatalf("payload read: %+v %d", h, cr.n)
	}
	if _, err = h.Rest(); err != nil {
		t.Fatal(err)
	}
}

func TestTraceVersionBeforeBodyBound(t *testing.T) {
	// The declared frame is within the frame bound but over the trace bound;
	// version 2 is returned after six bytes without reading its trace tag.
	cr := &counting{r: bytes.NewReader([]byte{0, 0, 2, 67, 8, 2, 0xa2, 2})}
	r := NewReader(cr, 4096, NewDecoder(testCounts))
	h, err := r.ReadHead(64, VersionRequired)
	if err != nil || h.Version != 2 || cr.n != 6 || cap(r.buf) != 0 {
		t.Fatalf("head %v, read %d, err %v", h, cr.n, err)
	}
}
