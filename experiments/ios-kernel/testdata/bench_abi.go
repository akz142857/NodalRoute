package main

import "C"

//export NRBenchDNS
func NRBenchDNS(data *C.uchar, n C.int) C.ulonglong {
	raw := configBytes(data, n)
	if _, _, err := labNode(raw); err != nil {
		return 0
	}
	return C.ulonglong(lab.create(func() (*session, error) {
		e, err := loadEngine(raw, false, nil)
		if err != nil {
			return nil, err
		}
		s, err := startPlane(e, true, true, false)
		if err != nil {
			e.close()
		}
		return s, err
	}))
}
