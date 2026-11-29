package main

import "runtime/debug"

// version is set at build time with -ldflags "-X main.version=...".
var version string

// buildVersion names this build: the version set at build time, else the
// commit it was built from, else "dev".
func buildVersion() string {
	if version != "" {
		return version
	}
	if info, ok := debug.ReadBuildInfo(); ok {
		for _, s := range info.Settings {
			if s.Key == "vcs.revision" && len(s.Value) >= 12 {
				return s.Value[:12]
			}
		}
	}
	return "dev"
}
