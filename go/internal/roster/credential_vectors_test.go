package roster

import (
	"fmt"
	"testing"
	"time"
)

type credentialCase struct {
	Name    string   `json:"name"`
	Noise   string   `json:"noise"`
	Records []string `json:"expect"`
}

type credentialFile struct {
	NetworkID string           `json:"network_id"`
	Now       int64            `json:"now"`
	Keys      []vectorKey      `json:"keys"`
	Roster    []string         `json:"roster"`
	Cases     []credentialCase `json:"cases"`
}

func credentialVectors(t *testing.T) credentialFile {
	s, keys, network, adds := chain(t, 9)
	phone, revoked, unknown := device("phone-1"), device("phone-revoked"), device("phone-unknown")
	member := signed(t, keys[3], network, payload(memberKind, 20, phone))
	files := device("files-1")
	service := signed(t, keys[2], network, payload(serviceKind, 23, files))
	applyOK(t, s, testNow, service, member, signed(t, keys[0], network, payload(memberKind, 21, revoked)), signed(t, keys[0], network, payload(revokeKind, 22, revoked)))
	f := credentialFile{NetworkID: hx(network[:]), Now: testNow.UnixMilli(), Keys: namedKeys(append(keys, phone, revoked, unknown, files)...)}
	for _, env := range s.Records() {
		f.Roster = append(f.Roster, hx(env))
	}
	add := func(name string, noise [32]byte, envs ...[]byte) {
		c := credentialCase{Name: name, Noise: hx(noise[:]), Records: []string{}}
		for _, env := range envs {
			c.Records = append(c.Records, hx(env))
		}
		f.Cases = append(f.Cases, c)
	}
	add("genesis", keys[0].noise, adds[0])
	for _, depth := range []int{1, 3, 8, 9} {
		var envs [][]byte
		if depth <= MaxOwnerDepth {
			for i := depth; i >= 0; i-- {
				envs = append(envs, adds[i])
			}
		}
		add(fmt.Sprintf("owner-depth-%d", depth), keys[depth].noise, envs...)
	}
	add("member-signed-by-depth-three-owner", phone.noise, member, adds[3], adds[2], adds[1], adds[0])
	add("service-signed-by-depth-two-owner", files.noise, service, adds[2], adds[1], adds[0])
	add("unknown", unknown.noise)
	add("revoked-member", revoked.noise)
	return f
}

func testCredentialVectors(t *testing.T) {
	var f credentialFile
	readVector(t, "credentials", &f)
	s := New([32]byte(unhex(t, f.NetworkID)))
	envs := make([][]byte, 0, len(f.Roster))
	for _, env := range f.Roster {
		envs = append(envs, unhex(t, env))
	}
	now := time.UnixMilli(f.Now)
	applyOK(t, s, now, envs...)
	for _, c := range f.Cases {
		t.Run(c.Name, func(t *testing.T) {
			got := []string{}
			records := s.Credentials([32]byte(unhex(t, c.Noise)), now)
			for _, r := range records {
				got = append(got, hx(r))
			}
			equalVector(t, got, c.Records)
			if len(records) == 0 {
				return
			}
			receiver := New(s.network)
			applyOK(t, receiver, now, records...)
			role, name, ok := receiver.Admit([32]byte(unhex(t, c.Noise)), now)
			wantRole, wantName, wantOK := s.Admit([32]byte(unhex(t, c.Noise)), now)
			if role != wantRole || name != wantName || ok != wantOK {
				t.Fatal("credentials do not establish admission")
			}
		})
	}
}
