// Package strictpb decodes protobuf messages from peers in one form only,
// as every keywire implementation does.
//
// A field the message declares must have its declared wire type, appear at
// most once unless repeated, never carry its default value, and hold a
// value in range: a bool 0 or 1, an enum from 0 to 2^31-1, a string valid
// UTF-8. Fields appear in ascending order of their numbers. Integers are
// shortest-form varints. A field the message does not declare is checked
// for being well formed and then skipped, so that later versions may add
// fields; groups are refused.
package strictpb

import (
	"errors"
	"math"
	"unicode/utf8"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
)

// ErrMalformed is every refusal.
var ErrMalformed = errors.New("protobuf: malformed message")

// maxDepth bounds nested messages.
const maxDepth = 8

// Unmarshal checks b against m's message and decodes it into m.
func Unmarshal(b []byte, m proto.Message) error {
	if err := Check(b, m.ProtoReflect().Descriptor()); err != nil {
		return err
	}
	return proto.Unmarshal(b, m)
}

// Check reports whether b is md in the one form Unmarshal takes.
func Check(b []byte, md protoreflect.MessageDescriptor) error {
	return check(b, md, 0, nil)
}

// Closed is a stricter form, for protocols that add fields only with a new
// version: a field the message does not declare is refused, at most one
// field of a oneof appears, and each repeated field holds at most Most(fd)
// elements in each message holding it, counted before anything is
// allocated.
//
// Open, if set, names the messages that are open nonetheless: a field
// such a message does not declare is checked for being well formed and
// skipped, as Check does, and never kept.
type Closed struct {
	Most func(fd protoreflect.FieldDescriptor) int
	Open func(md protoreflect.MessageDescriptor) bool
}

// Unmarshal checks b against m's message in the closed form and decodes it
// into m.
func (c *Closed) Unmarshal(b []byte, m proto.Message) error {
	if err := c.Check(b, m.ProtoReflect().Descriptor()); err != nil {
		return err
	}
	return proto.UnmarshalOptions{DiscardUnknown: true}.Unmarshal(b, m)
}

// Check reports whether b is md in the closed form.
func (c *Closed) Check(b []byte, md protoreflect.MessageDescriptor) error {
	return check(b, md, 0, c)
}

func check(b []byte, md protoreflect.MessageDescriptor, depth int, closed *Closed) error {
	if depth > maxDepth {
		return ErrMalformed
	}
	fields := md.Fields()
	previous := protoreflect.FieldNumber(0)
	run := 0
	var oneofs []protoreflect.OneofDescriptor
	open := closed == nil || closed.Open != nil && closed.Open(md)
	for len(b) > 0 {
		tag, n := varint(b)
		if n == 0 {
			return ErrMalformed
		}
		b = b[n:]
		num, wire := protoreflect.FieldNumber(tag>>3), tag&7
		if tag>>3 > math.MaxInt32 || !num.IsValid() || num < previous {
			return ErrMalformed
		}
		fd := fields.ByNumber(num)
		if fd != nil && num == previous && !fd.IsList() {
			return ErrMalformed
		}
		if fd == nil && !open {
			return ErrMalformed
		}
		if closed != nil && fd != nil {
			if num != previous {
				run = 0
			}
			if fd.IsList() {
				// Fields come in ascending order, so a repeated field's
				// elements are one run.
				if run++; run > closed.Most(fd) {
					return ErrMalformed
				}
			}
			if o := fd.ContainingOneof(); o != nil && !o.IsSynthetic() {
				for _, seen := range oneofs {
					if seen == o {
						return ErrMalformed
					}
				}
				oneofs = append(oneofs, o)
			}
		}
		previous = num
		var value []byte
		var v uint64
		switch wire {
		case 0:
			if v, n = varint(b); n == 0 {
				return ErrMalformed
			}
			b = b[n:]
		case 1, 5:
			size := 8
			if wire == 5 {
				size = 4
			}
			if len(b) < size {
				return ErrMalformed
			}
			b = b[size:]
		case 2:
			if v, n = varint(b); n == 0 || v > uint64(len(b)-n) {
				return ErrMalformed
			}
			value, b = b[n:n+int(v)], b[n+int(v):]
		default:
			return ErrMalformed
		}
		if fd == nil {
			continue
		}
		if err := field(fd, wire, v, value, depth, closed); err != nil {
			return err
		}
	}
	return nil
}

// field checks a declared field's value.
func field(fd protoreflect.FieldDescriptor, wire, v uint64, value []byte, depth int, closed *Closed) error {
	if fd.IsMap() {
		return ErrMalformed
	}
	switch fd.Kind() {
	case protoreflect.BoolKind:
		if wire != 0 || v > 1 || v == 0 && !fd.IsList() {
			return ErrMalformed
		}
	case protoreflect.EnumKind:
		if wire != 0 || v > math.MaxInt32 || v == 0 && !fd.IsList() {
			return ErrMalformed
		}
	case protoreflect.Int64Kind, protoreflect.Uint64Kind:
		if wire != 0 || v == 0 && !fd.IsList() {
			return ErrMalformed
		}
	case protoreflect.Uint32Kind:
		if wire != 0 || v > math.MaxUint32 || v == 0 && !fd.IsList() {
			return ErrMalformed
		}
	case protoreflect.StringKind:
		if wire != 2 || !utf8.Valid(value) || len(value) == 0 && !fd.IsList() {
			return ErrMalformed
		}
	case protoreflect.BytesKind:
		if wire != 2 || len(value) == 0 && !fd.IsList() {
			return ErrMalformed
		}
	case protoreflect.MessageKind:
		if wire != 2 {
			return ErrMalformed
		}
		return check(value, fd.Message(), depth+1, closed)
	default:
		// keywire's messages use no other kind.
		return ErrMalformed
	}
	return nil
}

// varint decodes a shortest-form varint, returning 0 bytes for any other.
func varint(b []byte) (uint64, int) {
	var v uint64
	for i := 0; i < 10 && i < len(b); i++ {
		c := b[i]
		if i == 9 && c > 1 {
			return 0, 0
		}
		v |= uint64(c&0x7f) << (7 * i)
		if c < 0x80 {
			if i > 0 && c == 0 {
				return 0, 0
			}
			return v, i + 1
		}
	}
	return 0, 0
}
