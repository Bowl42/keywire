package roster

import "testing"

func BenchmarkApply2048(b *testing.B) {
	_, _, network, envs := fullRoster(b)
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		s := New(network)
		for start := 0; start < len(envs); start += MaxBatch {
			if _, err := s.Apply(envs[start:min(start+MaxBatch, len(envs))], testNow); err != nil {
				b.Fatal(err)
			}
		}
	}
}

func BenchmarkApplyOneInto2048(b *testing.B) {
	baseline, keys, network, _ := fullRoster(b)
	envs := [][]byte{signed(b, keys[0], network, payload(memberKind, 10000, device("phone-0")))}
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		s := *baseline
		if _, err := s.Apply(envs, testNow); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkAdmit(b *testing.B) {
	s, _, _, _ := fullRoster(b)
	noise := device("phone-0").noise
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		if _, _, ok := s.Admit(noise, testNow); !ok {
			b.Fatal("not admitted")
		}
	}
}

func BenchmarkScan(b *testing.B) {
	p := encoded(payload(memberKind, 1, device("phone-1")))
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		if _, err := scan(p, Version); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkVerify(b *testing.B) {
	a := device("node-a")
	network := NetworkID(a.pub)
	env := signed(b, a, network, payload(memberKind, 1, device("phone-1")))
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		if !validSigningKey(a.pub) || !verify(Version, a.pub, env[33:97], network, env[97:]) {
			b.Fatal("invalid")
		}
	}
}
