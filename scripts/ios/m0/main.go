// M0 C ABI. Only integers and call-scoped buffers cross the language boundary.
package main

import "C"
import (
	"context"
	"errors"
	"os"
	"runtime"
	"runtime/debug"
	"time"
	"unsafe"

	core "github.com/sagernet/sing-box/mobilecore"
)

// This entry point belongs only to the mobile archive (and its host
// harness). gVisor sizes each TCP dispatcher from GOMAXPROCS. Bound both
// startup fan-out and heap headroom across repeated checks in one process.
// Keep normal concurrent GC, without imposing a device memory limit.
func init() {
	if runtime.GOMAXPROCS(0) > 2 {
		runtime.GOMAXPROCS(2)
	}
	debug.SetGCPercent(50)
}

var channel core.Channel

func status(err error) C.int {
	switch {
	case err == nil:
		return 0
	case errors.Is(err, core.ErrBusy):
		return -2
	case errors.Is(err, os.ErrClosed):
		return -3
	case errors.Is(err, context.DeadlineExceeded):
		return -4
	default:
		return -1
	}
}

func copyResult(out *C.uchar, capacity C.int, packet []byte) C.int {
	if out == nil || len(packet) == 0 || len(packet) > int(capacity) {
		return -1
	}
	return C.int(copy(unsafe.Slice((*byte)(unsafe.Pointer(out)), len(packet)), packet))
}

//export NRM0Fixture
func NRM0Fixture(version C.int, out *C.uchar, capacity C.int) C.int {
	return copyResult(out, capacity, core.M0Fixture(int(version)))
}

//export NRM0Start
func NRM0Start() C.ulonglong {
	id, err := channel.Start()
	if err != nil {
		return 0
	}
	return C.ulonglong(id)
}

//export NRCheckNode
func NRCheckNode(data *C.uchar, size C.int) C.int {
	if data == nil || size <= 0 || size > core.MaxConfig {
		return -1
	}
	return status(core.CheckNode(unsafe.Slice((*byte)(unsafe.Pointer(data)), int(size))))
}

//export NRReserveLatency
func NRReserveLatency() C.ulonglong { return C.ulonglong(core.ReserveLatency()) }

//export NRCancelLatency
func NRCancelLatency(id C.ulonglong) { core.CancelLatency(uint64(id)) }

//export NRMeasureSelected
func NRMeasureSelected(id C.ulonglong, data *C.uchar, size C.int) C.int {
	if data == nil || size <= 0 || size > core.MaxConfig {
		return -1
	}
	ms, err := core.MeasureSelected(uint64(id), unsafe.Slice((*byte)(unsafe.Pointer(data)), int(size)))
	if err != nil {
		return status(err)
	}
	return C.int(ms)
}

//export NRStartSelected
func NRStartSelected(data *C.uchar, size C.int) C.ulonglong {
	if data == nil || size <= 0 || size > core.MaxConfig {
		return 0
	}
	id, err := channel.StartSelected(unsafe.Slice((*byte)(unsafe.Pointer(data)), int(size)))
	if err != nil {
		return 0
	}
	return C.ulonglong(id)
}

//export NRStartVPN
func NRStartVPN(data *C.uchar, size C.int) C.ulonglong {
	if data == nil || size <= 0 || size > core.MaxConfig {
		return 0
	}
	id, err := channel.StartVPN(unsafe.Slice((*byte)(unsafe.Pointer(data)), int(size)))
	if err != nil {
		return 0
	}
	return C.ulonglong(id)
}

//export NRM0StartRemote
func NRM0StartRemote(data *C.uchar, size C.int, config *C.uchar, length C.int) C.ulonglong {
	if config == nil || length <= 0 || length > core.MaxConfig || data == nil || (size != 22 && size != 23) {
		return 0
	}
	p := unsafe.Slice((*byte)(unsafe.Pointer(data)), int(size))
	if size == 23 && p[22] != 2 {
		return 0
	}
	id, err := channel.StartRemote([4]byte(p[:4]), uint16(p[4])<<8|uint16(p[5]), p[6:22], size == 23, unsafe.Slice((*byte)(unsafe.Pointer(config)), int(length)))
	if err != nil {
		return 0
	}
	return C.ulonglong(id)
}

//export NRM0Stop
func NRM0Stop(id C.ulonglong) C.int {
	return status(channel.Stop(uint64(id)))
}

//export NRM0Send
func NRM0Send(id C.ulonglong, input *C.uchar, size C.int) C.int {
	if input == nil || size <= 0 || size > core.MaxBatch {
		return -1
	}
	return status(channel.Send(uint64(id), unsafe.Slice((*byte)(unsafe.Pointer(input)), int(size))))
}

//export NRM0Receive
func NRM0Receive(id C.ulonglong, out *C.uchar, capacity C.int, timeoutMS C.int) C.int {
	if out == nil || capacity < core.MaxBatch || timeoutMS <= 0 || timeoutMS > 5000 {
		return -1
	}
	data, err := channel.Receive(uint64(id), time.Duration(timeoutMS)*time.Millisecond)
	if err != nil {
		return status(err)
	}
	return copyResult(out, capacity, data)
}
func main() {}
