package nodekit

import "github.com/openvandra/keywire/go/internal/jsonfile"

// writeFile replaces path atomically with data readable only by its owner.
func writeFile(path string, data []byte) error { return jsonfile.Write(path, data) }

// readFile reads path, of at most limit bytes; ok is false if it does not
// exist.
func readFile(path string, limit int) ([]byte, bool, error) { return jsonfile.Read(path, limit) }

// strictJSON decodes b into v only if b is exactly what encoding v gives
// back: no other spelling, field or white space.
func strictJSON(b []byte, v any) error { return jsonfile.Strict(b, v) }
