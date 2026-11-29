package keywire

// MaxApp bounds an application identifier, in bytes.
const MaxApp = 64

// ValidApp says whether app may identify an application: 1 to MaxApp bytes
// of lowercase ASCII letters, digits, '.', '-' and '_', as in "chat" or
// "com.example.chat".
//
// Every handshake between devices binds the application identifier, so
// devices of different applications never complete one, even on the same
// Network keys. Relays carry no application identifier and serve any.
func ValidApp(app string) bool {
	if len(app) == 0 || len(app) > MaxApp {
		return false
	}
	for i := 0; i < len(app); i++ {
		if !appByte(app[i]) {
			return false
		}
	}
	return true
}

func appByte(c byte) bool {
	return 'a' <= c && c <= 'z' || '0' <= c && c <= '9' || c == '.' || c == '-' || c == '_'
}
