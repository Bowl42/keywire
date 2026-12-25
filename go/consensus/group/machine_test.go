package group

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"

	"github.com/openvandra/keywire/go/consensus"
)

const testMaxEntry = 64 << 10

var errConflict = errors.New("revision mismatch")

type testCommand struct {
	Kind       string
	Key        string
	Value      []byte
	IfRevision uint64
}

type testProposal struct {
	Op, Principal string
	At            int64
	Command       testCommand
}

type testResult struct {
	Code     string
	Revision uint64
}

type testEntry struct {
	Value    []byte
	Revision uint64
}

type testRecord struct {
	Digest string
	Result testResult
}

type testMachine struct {
	Group   consensus.Epoch
	Index   uint64
	Entries map[string]testEntry
	Ledger  map[string]testRecord
}

func encodeTest(value any) []byte {
	data, err := json.Marshal(value)
	if err != nil {
		panic(err)
	}
	return data
}

func decodeEntry(data []byte) testEntry {
	var entry testEntry
	if len(data) > 0 {
		if err := json.Unmarshal(data, &entry); err != nil {
			panic(err)
		}
	}
	return entry
}

func decodeResult(data []byte) testResult {
	var result testResult
	if err := json.Unmarshal(data, &result); err != nil {
		panic(err)
	}
	return result
}

func testRead(node *Node, key string) testEntry {
	data, err := node.Query(key)
	if err != nil {
		panic(err)
	}
	return decodeEntry(data)
}

func (p testProposal) Encode() []byte { return encodeTest(p) }

func newTestMachine(epoch consensus.Epoch) *testMachine {
	return &testMachine{Group: epoch, Entries: map[string]testEntry{}, Ledger: map[string]testRecord{}}
}

func (m *testMachine) Epoch() consensus.Epoch           { return m.Group }
func (m *testMachine) Applied() uint64                  { return m.Index }
func (m *testMachine) Encode() []byte                   { return encodeTest(m) }
func (m *testMachine) Hash() [32]byte                   { return sha256.Sum256(m.Encode()) }
func (m *testMachine) Query(key string) ([]byte, error) { return encodeTest(m.Entries[key]), nil }

func (r testResult) response() Result {
	result := Result{Data: encodeTest(r)}
	if r.Code == "conflict" {
		result.Err = errConflict
	}
	return result
}

func (m *testMachine) Prepare(data []byte) (Operation, *Result, error) {
	var p testProposal
	if err := json.Unmarshal(data, &p); err != nil {
		return Operation{}, nil, err
	}
	if p.Op == "" || p.Command.Kind != "put" {
		return Operation{}, nil, errors.New("invalid put")
	}
	digest := sha256.Sum256(encodeTest(p.Command))
	op := Operation{Key: p.Principal + "/" + p.Op, Digest: hex.EncodeToString(digest[:])}
	if record, ok := m.Ledger[op.Key]; ok {
		result := answer(record.Result.response(), record.Digest, op.Digest)
		return op, &result, nil
	}
	if len(p.Command.Key)+len(p.Command.Value) > testMaxEntry {
		return Operation{}, nil, ErrFull
	}
	return op, nil, nil
}

func (m *testMachine) Apply(index uint64, data []byte) (Operation, Result, bool) {
	m.Index = index
	op, previous, err := m.Prepare(data)
	if err != nil {
		return Operation{}, Result{}, false
	}
	if previous != nil {
		return op, *previous, true
	}
	var p testProposal
	if err := json.Unmarshal(data, &p); err != nil {
		panic(err)
	}
	cmd := p.Command
	result := testResult{Code: "conflict"}
	if m.Entries[cmd.Key].Revision == cmd.IfRevision {
		m.Entries[cmd.Key] = testEntry{cmd.Value, index}
		result = testResult{"ok", index}
	}
	m.Ledger[op.Key] = testRecord{op.Digest, result}
	return op, result.response(), true
}

type memStore struct {
	rows map[string][]byte
	fail bool
}

func (s *memStore) New(epoch consensus.Epoch) Machine { return newTestMachine(epoch) }
func (s *memStore) Load(context.Context) (Machine, error) {
	if s.rows == nil {
		return nil, nil
	}
	return s.Decode(s.rows["state"])
}

func (s *memStore) Decode(data []byte) (Machine, error) {
	var machine testMachine
	if err := json.Unmarshal(data, &machine); err != nil {
		return nil, err
	}
	if machine.Entries == nil || machine.Ledger == nil {
		return nil, errors.New("incomplete snapshot")
	}
	return &machine, nil
}

func (s *memStore) Drop(context.Context) error {
	if s.fail {
		return errors.New("store: disk full")
	}
	s.rows = nil
	return nil
}

func (s *memStore) Save(_ context.Context, m Machine) error {
	if s.fail {
		return errors.New("store: disk full")
	}
	s.rows = map[string][]byte{"state": m.Encode()}
	return nil
}

func (s *memStore) Flush(ctx context.Context, m Machine) error { return s.Save(ctx, m) }
