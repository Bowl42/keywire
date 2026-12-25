package keywire

import (
	"encoding/hex"
	"fmt"
	"net/url"
	"strings"

	"github.com/openvandra/keywire/go/internal/urls"
)

// relayNetworkURL is the URL at which a device of network dials the Relay
// at base. Naming the Network in it lets a Relay pick where its sessions
// meet before any message, as one that keeps each Network in its own
// instance must.
func relayNetworkURL(base string, network NetworkID) (string, error) {
	u, err := url.Parse(base)
	if err != nil {
		return "", err
	}
	return u.JoinPath(hex.EncodeToString(network[:])).String(), nil
}

// relayURLNetwork is the Network a dial to the Relay names in its path.
func relayURLNetwork(p string) (NetworkID, bool) {
	var network NetworkID
	last := p[strings.LastIndexByte(p, '/')+1:]
	if !lowerHex(last, len(network)) {
		return network, false
	}
	_, _ = hex.Decode(network[:], []byte(last))
	return network, true
}

// lowerHex reports whether s is n bytes in lowercase hex, as keywire writes
// them.
func lowerHex(s string, n int) bool {
	if len(s) != 2*n {
		return false
	}
	for i := 0; i < len(s); i++ {
		if c := s[i]; (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// ValidEndpoint reports whether url is a ws or wss URL keywire takes as a
// device's endpoint or a relay: at most 128 bytes in the grammar of
// spec/README.md.
func ValidEndpoint(url string) bool { return urls.Endpoint(url) }

// checkURL refuses a URL keywire does not dial, naming it only when it is
// short enough to be one, so that the error stays bounded.
func checkURL(url string) error {
	switch {
	case urls.Endpoint(url):
		return nil
	case len(url) > urls.MaxEndpoint:
		return fmt.Errorf("keywire: a URL of %d bytes is longer than the %d keywire takes", len(url), urls.MaxEndpoint)
	}
	return fmt.Errorf("keywire: %q is not a ws or wss URL keywire takes", url)
}
