//go:build windows

package keywire

import (
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/windows"
)

// setACL gives path the DACL of sddl, protected, inheriting nothing; a
// null DACL where sddl is empty.
func setACL(t *testing.T, path, sddl string) {
	t.Helper()
	var dacl *windows.ACL
	if sddl != "" {
		sd, err := windows.SecurityDescriptorFromString(sddl)
		if err != nil {
			t.Fatal(err)
		}
		if dacl, _, err = sd.DACL(); err != nil {
			t.Fatal(err)
		}
	}
	if err := windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil); err != nil {
		t.Fatal(err)
	}
}

// userSID is the SID of the user running the test, as an SDDL string.
func userSID(t *testing.T) string {
	t.Helper()
	u, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	return u.User.Sid.String()
}

// TestHostSecretACL: a secret file is made with a protected ACL of its
// maker, SYSTEM and Administrators alone, and read back; one whose ACL
// lets Users or Everyone at it, or that has no DACL, is refused.
func TestHostSecretACL(t *testing.T) {
	path := filepath.Join(t.TempDir(), "keywire", "loopback-secret")
	key := (&hostSecret{path: path}).get()
	if len(key) != hostSecretSize {
		t.Fatal("no secret made")
	}
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatal(err)
	}
	control, _, err := sd.Control()
	if err != nil {
		t.Fatal(err)
	}
	if control&windows.SE_DACL_PROTECTED == 0 {
		t.Fatal("the ACL inherits")
	}
	dacl, _, err := sd.DACL()
	if err != nil || dacl == nil || dacl.AceCount != 3 {
		t.Fatalf("ACL %v, %v", dacl, err)
	}
	if again := (&hostSecret{path: path}).get(); string(again) != string(key) {
		t.Fatal("not read back")
	}
	// A new secret's file has its ACL from its making, empty as it is.
	tmp, err := createSecretTemp(filepath.Dir(path))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Remove(tmp.Name()) }()
	tsd, err := windows.GetSecurityInfo(windows.Handle(tmp.Fd()), windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatal(err)
	}
	if c, _, err := tsd.Control(); err != nil || c&windows.SE_DACL_PROTECTED == 0 {
		t.Fatal("a new file inherits its ACL", err)
	}
	if d, _, err := tsd.DACL(); err != nil || d == nil || d.AceCount != 3 {
		t.Fatalf("new file's ACL %v, %v", d, err)
	}
	// While it is open, no one else opens it.
	if f, err := os.Open(tmp.Name()); err == nil {
		_ = f.Close()
		t.Fatal("opened a new secret's file while it is being made")
	}
	_ = tmp.Close()
	user := userSID(t)
	for name, sddl := range map[string]string{
		"Users":    "D:P(A;;FA;;;" + user + ")(A;;FR;;;BU)",
		"Everyone": "D:P(A;;FA;;;" + user + ")(A;;FR;;;WD)",
		"no DACL":  "",
	} {
		p := filepath.Join(t.TempDir(), "secret")
		if err := os.WriteFile(p, make([]byte, hostSecretSize), 0o600); err != nil {
			t.Fatal(err)
		}
		setACL(t, p, sddl)
		if (&hostSecret{path: p}).get() != nil {
			t.Errorf("a secret file open to %s taken", name)
		}
	}
	// The owner, SYSTEM and Administrators alone, and an entry denying an
	// unrelated group (Guests: an entry denying Everyone would deny this
	// user too, coming first): taken.
	p := filepath.Join(t.TempDir(), "secret")
	if err := os.WriteFile(p, make([]byte, hostSecretSize), 0o600); err != nil {
		t.Fatal(err)
	}
	setACL(t, p, "D:P(D;;FA;;;BG)(A;;FA;;;"+user+")(A;;FA;;;SY)(A;;FA;;;BA)")
	if (&hostSecret{path: p}).get() == nil {
		t.Error("a private secret file refused")
	}
}
