package nodekit

import "fmt"

// orDefault is v, or d if v is zero. A negative v is a programming error.
func orDefault[T ~int | ~int64](v, d T, name string) T {
	if v < 0 {
		panic(fmt.Sprintf("nodekit: %s must not be negative", name))
	}
	if v == 0 {
		return d
	}
	return v
}
