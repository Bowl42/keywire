package keywire

import "github.com/openvandra/keywire/go/internal/domain"

// Domain is the signature namespace shared by network IDs, records, tokens
// and invites. The zero value uses "keywire". It is independent of App.
type Domain = domain.Domain

// NewDomain accepts 1 to 64 printable ASCII bytes (0x21 through 0x7e).
func NewDomain(value string) (Domain, error) { return domain.New(value) }
