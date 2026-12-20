//go:build darwin || linux

package group

import (
	"time"

	"golang.org/x/sys/unix"
)

// bootClock counts while the machine sleeps: CLOCK_BOOTTIME on Linux;
// on macOS CLOCK_MONOTONIC, which is mach_continuous_time.
type bootClock struct{}

// SystemClock is the clock a Node's group runs on.
func SystemClock() Clock { return bootClock{} }

func (bootClock) Now() time.Duration {
	var ts unix.Timespec
	if err := unix.ClockGettime(bootClockID, &ts); err != nil {
		panic(err)
	}
	return time.Duration(ts.Nano())
}
