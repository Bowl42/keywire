// Package domain defines the application-selected signature namespace.
package domain

import "errors"

const MaxLength = 64

// Domain is a validated signature namespace. Its zero value means "keywire".
type Domain struct{ value string }

// New accepts 1 to 64 printable ASCII bytes excluding spaces.
func New(value string) (Domain, error) {
	if len(value) == 0 || len(value) > MaxLength {
		return Domain{}, errors.New("keywire: domain must be 1 to 64 printable ASCII bytes without spaces")
	}
	for i := range value {
		if value[i] < 0x21 || value[i] > 0x7e {
			return Domain{}, errors.New("keywire: invalid domain character")
		}
	}
	if value == "keywire" {
		return Domain{}, nil
	}
	return Domain{value}, nil
}
func (d Domain) String() string {
	if d.value == "" {
		return "keywire"
	}
	return d.value
}

// Choose supports optional domain arguments; more than one is a programming error.
func Choose(ds []Domain) Domain {
	if len(ds) > 1 {
		panic("keywire: expected at most one domain")
	}
	if len(ds) == 1 {
		return ds[0]
	}
	return Domain{}
}
