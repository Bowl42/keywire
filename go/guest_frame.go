package keywire

import (
	"encoding/binary"
	"io"

	"github.com/openvandra/keywire/go/internal/roster"
	"github.com/openvandra/keywire/go/internal/strictpb"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
)

const maxInviteFrame = 64 * 1024

// closedInvite decodes invite frames with their repeated fields bounded,
// counted before any is allocated.
var closedInvite = strictpb.Closed{Most: func(fd protoreflect.FieldDescriptor) int {
	switch fd.Name() {
	case "name_records":
		return MaxNameRecords
	case "chain":
		return roster.MaxCredentials
	}
	return 0
}}

// readInviteFrame reads one framed message, decoded in closed form.
func readInviteFrame(r io.Reader, message proto.Message) error {
	var header [4]byte
	if _, err := io.ReadFull(r, header[:]); err != nil {
		return err
	}
	size := binary.BigEndian.Uint32(header[:])
	if size > maxInviteFrame {
		return ErrRefused
	}
	b := make([]byte, int(size))
	if _, err := io.ReadFull(r, b); err != nil {
		return err
	}
	return closedInvite.Unmarshal(b, message)
}

func writeInviteFrame(w io.Writer, message proto.Message) error {
	if proto.Size(message) > maxInviteFrame {
		return ErrRefused
	}
	b, err := proto.Marshal(message)
	if err != nil {
		return err
	}
	var header [4]byte
	binary.BigEndian.PutUint32(header[:], uint32(len(b)))
	if _, err := w.Write(header[:]); err != nil {
		return err
	}
	_, err = w.Write(b)
	return err
}
