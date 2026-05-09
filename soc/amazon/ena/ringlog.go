// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package ena

import (
	"fmt"
	"sync"
)

// RingLog is a simple in-memory ring buffer for log messages.
// Messages are appended with Logf and flushed to a callback with Flush.
// Safe for concurrent use from multiple goroutines.
var RingLog ringLog

type ringLog struct {
	mu   sync.Mutex
	buf  []string
	head int
	full bool
}

const ringLogSize = 512

func (r *ringLog) Logf(format string, args ...any) {
	msg := fmt.Sprintf(format, args...)
	r.mu.Lock()
	if r.buf == nil {
		r.buf = make([]string, ringLogSize)
	}
	r.buf[r.head] = msg
	r.head++
	if r.head >= ringLogSize {
		r.head = 0
		r.full = true
	}
	r.mu.Unlock()
}

// Flush calls fn for each buffered message in order, then clears.
func (r *ringLog) Flush(fn func(string)) {
	r.mu.Lock()
	if r.buf == nil {
		r.mu.Unlock()
		return
	}
	start := 0
	count := r.head
	if r.full {
		start = r.head
		count = ringLogSize
	}
	out := make([]string, count)
	for i := 0; i < count; i++ {
		out[i] = r.buf[(start+i)%ringLogSize]
	}
	r.head = 0
	r.full = false
	r.mu.Unlock()

	for _, s := range out {
		fn(s)
	}
}
