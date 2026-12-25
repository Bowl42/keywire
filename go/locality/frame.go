package locality

import (
	"encoding/binary"
	"errors"

	keywire "github.com/openvandra/keywire/go"
)

func encodeResponse(st keywire.Statement, records [][]byte) ([]byte, error) {
	b, err := st.Bytes()
	if err != nil {
		return nil, err
	}
	if len(records) > keywire.MaxSignerProof {
		return nil, errors.New("locality: too many proof records")
	}
	out := []byte{1, byte(len(b) >> 8), byte(len(b))}
	out = append(out, b...)
	out = append(out, byte(len(records)))
	for _, record := range records {
		if len(record) > 1536 {
			return nil, errors.New("locality: oversized proof record")
		}
		out = append(out, byte(len(record)>>8), byte(len(record)))
		out = append(out, record...)
	}
	return out, nil
}
func decodeResponse(b []byte) (keywire.Statement, [][]byte, error) {
	invalid := errors.New("locality: malformed proof")
	if len(b) < 4 || len(b) > maxResponse || b[0] != 1 {
		return keywire.Statement{}, nil, invalid
	}
	size := int(binary.BigEndian.Uint16(b[1:3]))
	b = b[3:]
	if size > keywire.MaxStatementSize || size > len(b)-1 {
		return keywire.Statement{}, nil, invalid
	}
	st, err := keywire.ParseStatement(b[:size])
	if err != nil {
		return keywire.Statement{}, nil, err
	}
	b = b[size:]
	count := int(b[0])
	b = b[1:]
	if count > keywire.MaxSignerProof {
		return keywire.Statement{}, nil, invalid
	}
	records := make([][]byte, 0, count)
	for range count {
		if len(b) < 2 {
			return keywire.Statement{}, nil, invalid
		}
		size = int(binary.BigEndian.Uint16(b[:2]))
		b = b[2:]
		if size > 1536 || size > len(b) {
			return keywire.Statement{}, nil, invalid
		}
		records = append(records, b[:size])
		b = b[size:]
	}
	if len(b) != 0 {
		return keywire.Statement{}, nil, invalid
	}
	return st, records, nil
}
