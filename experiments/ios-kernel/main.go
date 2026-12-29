package main

import "C"
import (
	"runtime"
	"runtime/debug"
	"sync"
	"time"
	"unsafe"
)

func init() {
	if runtime.GOMAXPROCS(0) > 2 {
		runtime.GOMAXPROCS(2)
	}
	debug.SetGCPercent(50)
}

type registry struct {
	sync.Mutex
	active     *session
	generation uint64
	closing    bool
	opening    bool
	users      sync.WaitGroup
}

var lab registry

func (r *registry) start() uint64 { return r.open(nil) }

func (r *registry) open(resolve resolver) uint64 {
	return r.create(func() (*session, error) { return startDNS(resolve) })
}
func (r *registry) create(start func() (*session, error)) uint64 {
	r.Lock()
	if r.active != nil || r.opening || r.closing || r.generation == ^uint64(0) {
		r.Unlock()
		return 0
	}
	r.opening = true
	r.Unlock()
	s, err := start()
	r.Lock()
	defer r.Unlock()
	r.opening = false
	if err != nil {
		return 0
	}
	r.active = s
	r.generation++
	return r.generation
}

func (r *registry) acquire(id uint64) *session {
	r.Lock()
	defer r.Unlock()
	if r.active == nil || r.generation != id {
		return nil
	}
	r.users.Add(1)
	return r.active
}

func (r *registry) stop(id uint64) int {
	r.Lock()
	if r.active == nil || r.generation != id {
		r.Unlock()
		return -3
	}
	s := r.active
	r.active = nil
	r.closing = true
	r.Unlock()
	s.cancel()
	r.users.Wait()
	s.close()
	r.Lock()
	r.closing = false
	r.Unlock()
	return 0
}

func bufferAt(p *C.uchar, n int) []byte { return unsafe.Slice((*byte)(unsafe.Pointer(p)), n) }

//export NRM0Fixture
func NRM0Fixture(version C.int, out *C.uchar, size C.int) C.int {
	b := fixtures[int(version)]
	if len(b) == 0 || out == nil || int(size) < len(b) {
		return -1
	}
	return C.int(copy(bufferAt(out, len(b)), b))
}

//export NRM0Start
func NRM0Start() C.ulonglong { return C.ulonglong(lab.start()) }

//export NRM0Stop
func NRM0Stop(id C.ulonglong) C.int { return C.int(lab.stop(uint64(id))) }

//export NRM0Send
func NRM0Send(id C.ulonglong, input *C.uchar, size C.int) C.int {
	if input == nil || size < 1 || size > capacity {
		return -1
	}
	s := lab.acquire(uint64(id))
	if s == nil {
		return -3
	}
	defer lab.users.Done()
	return C.int(s.send(bufferAt(input, int(size))))
}

//export NRM0Receive
func NRM0Receive(id C.ulonglong, out *C.uchar, size, timeout C.int) C.int {
	if out == nil || size < capacity || timeout <= 0 || timeout > 5000 {
		return -1
	}
	s := lab.acquire(uint64(id))
	if s == nil {
		return -3
	}
	defer lab.users.Done()
	return C.int(s.receive(bufferAt(out, capacity), time.Duration(timeout)*time.Millisecond))
}

func main() {}
