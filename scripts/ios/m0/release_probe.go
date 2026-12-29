// Copied only into the standalone --inspect-release executable. Do not ship
// forced collections or heap introspection in either mobile target.
package main

import "C"

import (
	"runtime"
	"runtime/debug"
	"unsafe"
)

//export NRInspectHeap
func NRInspectHeap(output *C.ulonglong, count, collect C.int) C.int {
	if output == nil || count != 8 {
		return -1
	}
	if collect != 0 {
		// Drain a previous sync.Pool generation, then request a collection
		// and return of idle pages. Only at matching post-stop checkpoints.
		runtime.GC()
		debug.FreeOSMemory()
	}
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	stats := unsafe.Slice(output, int(count))
	stats[0] = C.ulonglong(m.HeapAlloc)
	stats[1] = C.ulonglong(m.HeapObjects)
	stats[2] = C.ulonglong(m.HeapInuse)
	stats[3] = C.ulonglong(m.HeapIdle - m.HeapReleased)
	stats[4] = C.ulonglong(m.StackInuse)
	stats[5] = C.ulonglong(runtime.NumGoroutine())
	stats[6] = C.ulonglong(m.NumGC)
	stats[7] = C.ulonglong(m.NumForcedGC)
	return 0
}
