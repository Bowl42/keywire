package group

import "time"

// interruptClock counts while the machine sleeps: Go's monotonic clock
// on Windows reads the interrupt time, as QueryInterruptTime does.
type interruptClock struct{ start time.Time }

// SystemClock is the clock a Node's group runs on.
func SystemClock() Clock { return interruptClock{time.Now()} }

func (c interruptClock) Now() time.Duration { return time.Since(c.start) }
