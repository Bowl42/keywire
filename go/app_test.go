package keywire

import "testing"

// testApp is the application identifier every test uses.
const testApp = "test"

func TestValidApp(t *testing.T) {
	for _, app := range []string{"a", "chat", "com.example.chat", "my_app-2", string(make([]byte, 0)) + "x"} {
		if !ValidApp(app) {
			t.Fatalf("%q refused", app)
		}
	}
	long := make([]byte, MaxApp+1)
	for i := range long {
		long[i] = 'a'
	}
	for _, app := range []string{"", "Chat", "my app", "app/1", "app\x00", string(long), "é"} {
		if ValidApp(app) {
			t.Fatalf("%q accepted", app)
		}
	}
	if !ValidApp(string(long[:MaxApp])) {
		t.Fatal("longest refused")
	}
}

// Devices of different applications never complete a handshake.
func TestPrologueBindsApp(t *testing.T) {
	a := string(prologue("one", testNetwork, patternIK))
	b := string(prologue("two", testNetwork, patternIK))
	if a == b {
		t.Fatal("prologue ignores the app")
	}
	if string(prologue("ab", testNetwork, patternIK)) == string(prologue("a", testNetwork, patternIK))+"b" {
		t.Fatal("prologue app is ambiguous")
	}
}
