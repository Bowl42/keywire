package strictpb

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"

	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/reflect/protoregistry"

	_ "github.com/openvandra/keywire/go/internal/statepb"
	_ "github.com/openvandra/keywire/go/internal/wirepb"
)

type vector struct{ Message, Hex, Why string }

func TestVectors(t *testing.T) {
	raw, err := os.ReadFile("../../../testdata/vectors/proto/messages.json")
	if err != nil {
		t.Fatal(err)
	}
	var v struct{ Valid, Refuse []vector }
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	decode := func(c vector) error {
		mt, err := protoregistry.GlobalTypes.FindMessageByName(protoreflect.FullName(c.Message))
		if err != nil {
			t.Fatal(err)
		}
		b, err := hex.DecodeString(c.Hex)
		if err != nil {
			t.Fatal(err)
		}
		return Unmarshal(b, mt.New().Interface())
	}
	for _, c := range v.Valid {
		if err := decode(c); err != nil {
			t.Errorf("%s %s (%s): %v", c.Message, c.Hex, c.Why, err)
		}
	}
	for _, c := range v.Refuse {
		if decode(c) == nil {
			t.Errorf("%s %s (%s) accepted", c.Message, c.Hex, c.Why)
		}
	}
}
