// Command keywire-relay runs a keywire relay: it forwards encrypted
// connections between devices that cannot reach each other directly.
package main

import (
	"fmt"
	"os"
)

func main() {
	if err := runRelay(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "keywire-relay:", err)
		os.Exit(1)
	}
}
