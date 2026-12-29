package main

import "C"
import core "github.com/sagernet/sing-box/mobilecore"
import "unsafe"

//export NRLabEcho
func NRLabEcho(data *C.uchar, n C.int, der *C.uchar, m C.int) C.int {
	if data == nil || der == nil || n < 1 || n > 16384 || m < 1 || m > 4096 {
		return -1
	}
	if core.Echo(C.GoBytes(unsafe.Pointer(data), n), C.GoBytes(unsafe.Pointer(der), m)) != nil {
		return -1
	}
	return 0
}

//export NRBenchDNS
func NRBenchDNS(data *C.uchar, n C.int) C.ulonglong {
	if data == nil || n < 1 || n > 16384 {
		return 0
	}
	return C.ulonglong(channel.BenchDNS(C.GoBytes(unsafe.Pointer(data), n)))
}
