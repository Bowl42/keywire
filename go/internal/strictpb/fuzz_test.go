package strictpb_test

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/types/dynamicpb"

	"github.com/openvandra/keywire/go/internal/statepb"
	"github.com/openvandra/keywire/go/internal/strictpb"
	"github.com/openvandra/keywire/go/internal/wirepb"
)

// wireMessages is every message keywire puts on the wire, nested ones
// included, in a fixed order.
func wireMessages() []protoreflect.MessageDescriptor {
	var all []protoreflect.MessageDescriptor
	var add func(protoreflect.MessageDescriptors)
	add = func(ms protoreflect.MessageDescriptors) {
		for i := range ms.Len() {
			all = append(all, ms.Get(i))
			add(ms.Get(i).Messages())
		}
	}
	for _, f := range []protoreflect.FileDescriptor{
		wirepb.File_keywire_v1_forward_proto, wirepb.File_keywire_v1_guest_proto, wirepb.File_keywire_v1_pair_proto,
		wirepb.File_keywire_v1_relay_proto, wirepb.File_keywire_v1_roster_proto, statepb.File_keywire_state_v1_state_proto,
		wirepb.File_keywire_v1_sync_proto,
	} {
		add(f.Messages())
	}
	return all
}

// unknown tells whether m or a message within it holds fields its
// descriptor does not declare.
func unknown(m protoreflect.Message) bool {
	if len(m.GetUnknown()) != 0 {
		return true
	}
	found := false
	m.Range(func(fd protoreflect.FieldDescriptor, v protoreflect.Value) bool {
		if fd.Kind() != protoreflect.MessageKind {
			return true
		}
		if fd.IsList() {
			for i := range v.List().Len() {
				found = found || unknown(v.List().Get(i).Message())
			}
		} else {
			found = unknown(v.Message())
		}
		return !found
	})
	return found
}

// discardUnknown drops the fields m and the messages within it do not
// declare.
func discardUnknown(m protoreflect.Message) {
	m.SetUnknown(nil)
	m.Range(func(fd protoreflect.FieldDescriptor, v protoreflect.Value) bool {
		if fd.Kind() == protoreflect.MessageKind {
			if fd.IsList() {
				for i := range v.List().Len() {
					discardUnknown(v.List().Get(i).Message())
				}
			} else {
				discardUnknown(v.Message())
			}
		}
		return true
	})
}

// A message strictpb takes decodes, and is in the one form it is written
// in: written again, it is the same bytes. Unknown fields, which keywire
// skips and never passes on, are dropped first; without them the message
// is taken again as the same.
func FuzzUnmarshal(f *testing.F) {
	messages := wireMessages()
	index := map[protoreflect.FullName]byte{}
	for i, md := range messages {
		index[md.FullName()] = byte(i)
	}
	raw, err := os.ReadFile("../../../testdata/vectors/proto/messages.json")
	if err != nil {
		f.Fatal(err)
	}
	var v struct {
		Valid, Refuse []struct{ Message, Hex string }
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		f.Fatal(err)
	}
	for _, c := range append(v.Valid, v.Refuse...) {
		b, _ := hex.DecodeString(c.Hex)
		f.Add(index[protoreflect.FullName(c.Message)], b)
	}
	f.Fuzz(func(t *testing.T, which byte, b []byte) {
		md := messages[int(which)%len(messages)]
		m := dynamicpb.NewMessage(md)
		if err := strictpb.Unmarshal(b, m); err != nil {
			return
		}
		extended := unknown(m)
		discardUnknown(m)
		again, err := proto.MarshalOptions{Deterministic: true}.Marshal(m)
		if err != nil {
			t.Fatalf("%s %x: %v", md.FullName(), b, err)
		}
		if !extended && !bytes.Equal(again, b) {
			t.Fatalf("%s %x written again as %x", md.FullName(), b, again)
		}
		m2 := dynamicpb.NewMessage(md)
		if err := strictpb.Unmarshal(again, m2); err != nil || !proto.Equal(m, m2) {
			t.Fatalf("%s %x written again as %x, which is not taken alike: %v", md.FullName(), b, again, err)
		}
	})
}
