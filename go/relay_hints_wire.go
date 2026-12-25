package keywire

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"

	"github.com/openvandra/keywire/go/internal/mux"
)

func writeRelayHint(w io.Writer, h relayHint) error {
	b, err := json.Marshal(h)
	if err != nil {
		return err
	}
	if len(b) > maxRelayHintBytes {
		return errors.New("keywire: relay hint too large")
	}
	var header [4]byte
	binary.BigEndian.PutUint32(header[:], uint32(len(b)))
	if _, err := w.Write(header[:]); err != nil {
		return err
	}
	_, err = w.Write(b)
	return err
}

func readRelayHint(r io.Reader) (relayHint, error) {
	var h relayHint
	var header [4]byte
	if _, err := io.ReadFull(r, header[:]); err != nil {
		return h, err
	}
	size := binary.BigEndian.Uint32(header[:])
	if size > maxRelayHintBytes {
		return h, errors.New("keywire: relay hint too large")
	}
	b := make([]byte, size)
	if _, err := io.ReadFull(r, b); err != nil {
		return h, err
	}
	err := json.Unmarshal(b, &h)
	return h, err
}

func (n *Network) exchangeRelayHints(c *Conn, st *mux.Stream, opener bool) error {
	if _, _, ok := c.Admitted(); !ok {
		return ErrRefused
	}
	if opener {
		if err := writeRelayHint(st, n.relayHint(c)); err != nil {
			return err
		}
	}
	h, err := readRelayHint(st)
	if err != nil {
		return err
	}
	if !opener {
		if err := writeRelayHint(st, n.relayHint(c)); err != nil {
			return err
		}
	}
	if err := st.CloseWrite(); err != nil {
		return err
	}
	var extra [1]byte
	if count, err := st.Read(extra[:]); count != 0 || err != io.EOF {
		return errors.New("keywire: trailing relay hint data")
	}
	return n.receiveRelayHint(c, h)
}
