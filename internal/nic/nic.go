// Package nic asks network cards what they can do and changes it, through the
// ethtool interface of Linux.
package nic

import (
	"encoding/binary"
	"errors"
	"runtime"
	"unsafe"

	"golang.org/x/sys/unix"
)

const (
	getPause    = 0x12
	setPause    = 0x13
	getStrings  = 0x1b
	getSetSize  = 0x37
	getFeatures = 0x3a
	setFeatures = 0x3b

	featureNames = 4 // ETH_SS_FEATURES
	nameSize     = 32
)

// Names of features that the firewall cares about.
const (
	Gro          = "rx-gro"
	Tso          = "tx-tcp-segmentation"
	Checksum     = "rx-checksum"
	GroUDP       = "rx-udp-gro-forwarding"
	IPsecOffload = "esp-hw-offload"
	FlowOffload  = "hw-tc-offload"
	Hashing      = "rx-hashing"
)

// request is struct ifreq with a pointer.
type request struct {
	name [unix.IFNAMSIZ]byte
	data unsafe.Pointer
	_    [16]byte
}

// call sends the command that b begins with, and leaves the answer in b.
func call(port string, b []byte) error {
	var r request
	if len(port) >= len(r.name) {
		return errors.New("name too long")
	}
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	copy(r.name[:], port)
	r.data = unsafe.Pointer(&b[0])
	_, _, e := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), unix.SIOCETHTOOL, uintptr(unsafe.Pointer(&r)))
	runtime.KeepAlive(b)
	if e != 0 {
		return e
	}
	return nil
}

func put(b []byte, v ...uint32) {
	for i, x := range v {
		binary.NativeEndian.PutUint32(b[i*4:], x)
	}
}

func word(b []byte, n int) uint32 { return binary.NativeEndian.Uint32(b[n*4:]) }

// Feature is one that the driver knows.
type Feature struct {
	On bool
	// Fixed says that it cannot be changed.
	Fixed bool
	at    int
}

// Features lists the features of a port by name.
func Features(port string) (map[string]Feature, error) {
	size := make([]byte, 20) // command, reserved, mask (64 bits), one answer
	put(size, getSetSize, 0)
	binary.NativeEndian.PutUint64(size[8:], 1<<featureNames)
	if err := call(port, size); err != nil {
		return nil, err
	}
	n := int(word(size, 4))
	if n <= 0 || n > 1024 {
		return nil, errors.New("the driver names no features")
	}
	names := make([]byte, 12+n*nameSize)
	put(names, getStrings, featureNames, uint32(n))
	if err := call(port, names); err != nil {
		return nil, err
	}
	blocks := (n + 31) / 32
	state := make([]byte, 8+blocks*16) // available, requested, active, never changed
	put(state, getFeatures, uint32(blocks))
	if err := call(port, state); err != nil {
		return nil, err
	}
	out := map[string]Feature{}
	for i := range n {
		name := unix.ByteSliceToString(names[12+i*nameSize:][:nameSize])
		if name == "" {
			continue
		}
		bit := func(part int) bool { return word(state, 2+i/32*4+part)>>(i%32)&1 == 1 }
		out[name] = Feature{On: bit(2), Fixed: !bit(0) || bit(3), at: i}
	}
	return out, nil
}

// Set turns a feature of a port on or off.
func Set(port, name string, on bool) error {
	all, err := Features(port)
	if err != nil {
		return err
	}
	f, ok := all[name]
	if !ok || f.Fixed {
		return unix.EOPNOTSUPP
	}
	blocks := f.at/32 + 1
	for _, x := range all {
		blocks = max(blocks, x.at/32+1)
	}
	b := make([]byte, 8+blocks*8) // valid, requested
	put(b, setFeatures, uint32(blocks))
	put(b[8+f.at/32*8:], 1<<(f.at%32))
	if on {
		put(b[12+f.at/32*8:], 1<<(f.at%32))
	}
	return call(port, b)
}

// Pause is the flow control of a port (802.3x).
type Pause struct {
	// Auto says that both ends agree about it.
	Auto bool
	// Receive is to stop sending when the other end asks, and Send to ask for that.
	Receive, Send bool
}

// Flow returns what is in force on a port, which is what both ends agreed on.
func Flow(port string) (Pause, error) {
	b := make([]byte, 16)
	put(b, getPause)
	if err := call(port, b); err != nil {
		return Pause{}, err
	}
	return Pause{word(b, 1) != 0, word(b, 2) != 0, word(b, 3) != 0}, nil
}

// SetFlow changes what a port asks for. Most cards then connect again.
func SetFlow(port string, p Pause) error {
	flag := map[bool]uint32{true: 1}
	b := make([]byte, 16)
	put(b, setPause, flag[p.Auto], flag[p.Receive], flag[p.Send])
	return call(port, b)
}

// SetMTU changes the largest packet of an interface.
func SetMTU(port string, mtu int) error {
	r, err := unix.NewIfreq(port)
	if err != nil {
		return err
	}
	r.SetUint32(uint32(mtu))
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	return unix.IoctlIfreq(fd, unix.SIOCSIFMTU, r)
}
