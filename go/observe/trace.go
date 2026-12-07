package observe

import "errors"

// Bounds of a TraceContext (spec/observe.md, section 6).
const (
	ParentLen     = 55
	MaxTraceState = 512
	MaxStateItems = 32
)

// ErrTrace is returned by CheckTrace for a malformed trace context.
var ErrTrace = errors.New("observe: malformed trace context")

// CheckTrace checks tc as spec/observe.md section 6 states: a version 00
// traceparent of lowercase hex with non-zero trace and parent ids, and a
// tracestate, only beside one, of 1 to 512 bytes, at most 32 list
// members, no key twice.
func CheckTrace(tc TraceContext) error {
	if !validParent(tc.Parent) {
		return ErrTrace
	}
	if tc.State != "" && !validState(tc.State) {
		return ErrTrace
	}
	return nil
}

func isHex(c byte) bool { return c >= '0' && c <= '9' || c >= 'a' && c <= 'f' }

func validParent(p string) bool {
	if len(p) != ParentLen || p[0] != '0' || p[1] != '0' || p[2] != '-' || p[35] != '-' || p[52] != '-' {
		return false
	}
	nonZero := func(s string) bool {
		for i := 0; i < len(s); i++ {
			if !isHex(s[i]) {
				return false
			}
		}
		for i := 0; i < len(s); i++ {
			if s[i] != '0' {
				return true
			}
		}
		return false
	}
	return nonZero(p[3:35]) && nonZero(p[36:52]) && isHex(p[53]) && isHex(p[54])
}

func isOWS(c byte) bool { return c == ' ' || c == '\t' }

func validState(s string) bool {
	if len(s) == 0 || len(s) > MaxTraceState {
		return false
	}
	var keys [MaxStateItems]string
	n := 0
	for start := 0; start <= len(s); {
		end := start
		for end < len(s) && s[end] != ',' {
			end++
		}
		m := s[start:end]
		for len(m) > 0 && isOWS(m[0]) {
			m = m[1:]
		}
		for len(m) > 0 && isOWS(m[len(m)-1]) {
			m = m[:len(m)-1]
		}
		eq := -1
		for i := 0; i < len(m); i++ {
			if m[i] == '=' {
				eq = i
				break
			}
		}
		if eq < 0 || !validKey(m[:eq]) || !validValue(m[eq+1:]) {
			return false
		}
		if n == MaxStateItems {
			return false
		}
		for _, k := range keys[:n] {
			if k == m[:eq] {
				return false
			}
		}
		keys[n] = m[:eq]
		n++
		start = end + 1
	}
	return true
}

func lcalpha(c byte) bool { return c >= 'a' && c <= 'z' }
func lcdigit(c byte) bool { return lcalpha(c) || c >= '0' && c <= '9' }
func keyc(c byte) bool    { return lcdigit(c) || c == '_' || c == '-' || c == '*' || c == '/' }

// validKey: simple-key = lcalpha 0*255(lcalpha/DIGIT/"_"/"-"/"*"/"/");
// multi-tenant-key = tenant-id "@" system-id, tenant-id = (lcalpha/DIGIT)
// 0*240(...), system-id = lcalpha 0*13(...).
func validKey(k string) bool {
	at := -1
	for i := 0; i < len(k); i++ {
		if k[i] == '@' {
			if at >= 0 {
				return false
			}
			at = i
		} else if !keyc(k[i]) {
			return false
		}
	}
	if at < 0 {
		return len(k) >= 1 && len(k) <= 256 && lcalpha(k[0])
	}
	tenant, system := k[:at], k[at+1:]
	return len(tenant) >= 1 && len(tenant) <= 241 && lcdigit(tenant[0]) &&
		len(system) >= 1 && len(system) <= 14 && lcalpha(system[0])
}

// validValue: 0*255(chr) nblk-chr, chr = %x20 / nblk-chr, nblk-chr =
// %x21-2B / %x2D-3C / %x3E-7E.
func validValue(v string) bool {
	if len(v) == 0 || len(v) > 256 {
		return false
	}
	for i := 0; i < len(v); i++ {
		c := v[i]
		if c == ' ' {
			continue
		}
		if c < 0x21 || c > 0x7e || c == ',' || c == '=' {
			return false
		}
	}
	return v[len(v)-1] != ' '
}
