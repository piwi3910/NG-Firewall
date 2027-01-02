package threats

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"golang.org/x/sys/unix"

	"github.com/azrtydxb/Kuvryn-Guard/internal/ipset"
)

// passEvery is how often a packet of each listed sender goes on to the rules,
// which log and drop it. It is a little longer than the rules remember a
// sender, so the log has one entry a minute with and without this program.
const passEvery = 61 * time.Second

// filter is the program that a network card runs for each packet, and its maps.
type filter struct {
	prog          *ebpf.Program
	listed, never *ebpf.Map
	seen, dropped *ebpf.Map
}

func (f *filter) close() {
	if f == nil {
		return
	}
	_ = f.prog.Close()
	for _, m := range []*ebpf.Map{f.listed, f.never, f.seen, f.dropped} {
		_ = m.Close()
	}
}

// key is an address as the maps have it: IPv4 is written as IPv6, so one map
// has both.
type key struct {
	Bits uint32
	Addr [16]byte
}

func toKey(p netip.Prefix) key {
	bits := p.Bits()
	if p.Addr().Is4() {
		bits += 96
	}
	return key{uint32(bits), p.Addr().As16()}
}

func fill(name string, sets [][]ipset.Range) (*ebpf.Map, error) {
	values := map[key]uint32{}
	for i := len(sets) - 1; i >= 0; i-- { // the first list wins
		for _, r := range sets[i] {
			for _, p := range r.Prefixes() {
				values[toKey(p)] = uint32(i)
			}
		}
	}
	m, err := ebpf.NewMap(&ebpf.MapSpec{Name: name, Type: ebpf.LPMTrie, KeySize: 20, ValueSize: 4, MaxEntries: uint32(max(len(values), 1)), Flags: 1 /* BPF_F_NO_PREALLOC */})
	if err != nil {
		return nil, err
	}
	for k, v := range values {
		if err := m.Put(k, v); err != nil {
			_ = m.Close()
			return nil, err
		}
	}
	return m, nil
}

// newFilter loads a program that drops senders in lists that are not in never.
func newFilter(lists [][]ipset.Range, never []ipset.Range) (*filter, error) {
	f := &filter{}
	var errs [4]error
	f.listed, errs[0] = fill("ngfw_listed", lists)
	f.never, errs[1] = fill("ngfw_never", [][]ipset.Range{never})
	f.seen, errs[2] = ebpf.NewMap(&ebpf.MapSpec{Name: "ngfw_seen", Type: ebpf.LRUHash, KeySize: 16, ValueSize: 8, MaxEntries: 65536})
	f.dropped, errs[3] = ebpf.NewMap(&ebpf.MapSpec{Name: "ngfw_dropped", Type: ebpf.PerCPUArray, KeySize: 4, ValueSize: 8, MaxEntries: uint32(max(len(lists), 1))})
	err := errors.Join(errs[:]...)
	if err == nil {
		// It only looks at the headers, so it takes packets that are in several pieces too.
		// Without saying so, drivers refuse it on a port with jumbo frames.
		f.prog, err = ebpf.NewProgram(&ebpf.ProgramSpec{Name: "ngfw_threats", Type: ebpf.XDP, License: "Apache-2.0", Instructions: f.program(), Flags: unix.BPF_F_XDP_HAS_FRAGS})
	}
	if err != nil {
		f.close()
		return nil, err
	}
	return f, nil
}

// counts returns the packets dropped for each list.
func (f *filter) counts(n int) ([]int64, error) {
	out := make([]int64, n)
	for i := range out {
		var cpus []uint64
		if err := f.dropped.Lookup(uint32(i), &cpus); err != nil {
			return nil, err
		}
		for _, c := range cpus {
			out[i] += int64(c)
		}
	}
	return out, nil
}

// What a packet looks like, and what the kernel wants to hear.
const (
	xdpDrop, xdpPass = 1, 2

	etherIPv4, etherIPv6     = 0x0800, 0x86dd
	etherVLAN, etherQinQ     = 0x8100, 0x88a8
	etherPPPoE               = 0x8864
	pppIPv4, pppIPv6         = 0x0021, 0x0057
	etherSize                = 14
	vlanSize, pppoeSize      = 4, 8
	ipv4Size, ipv6Size       = 20, 40
	ipv4Source, ipv6Source   = 12, 8
	stackKey                 = -24 // key: bits, then the address
	stackAddr                = stackKey + 4
	stackNow, stackListIndex = -32, -36
)

// wire is a number of the packet as this machine reads it.
func wire(v uint16) int32 {
	var b [2]byte
	binary.BigEndian.PutUint16(b[:], v)
	return int32(binary.NativeEndian.Uint16(b[:]))
}

// program is written out here, so building the firewall needs no C compiler.
// R6 is where in the packet we are, R7 the end of the packet, R8 the list.
func (f *filter) program() asm.Instructions {
	// has jumps to pass if the packet ends before the next n bytes.
	has := func(n int32) asm.Instructions {
		return asm.Instructions{
			asm.Mov.Reg(asm.R2, asm.R6),
			asm.Add.Imm(asm.R2, n),
			asm.JGT.Reg(asm.R2, asm.R7, "pass"),
		}
	}
	var p asm.Instructions
	add := func(is ...asm.Instruction) { p = append(p, is...) }
	add(
		asm.LoadMem(asm.R6, asm.R1, 0, asm.Word), // data
		asm.LoadMem(asm.R7, asm.R1, 4, asm.Word), // data_end
	)
	add(has(etherSize)...)
	add(asm.LoadMem(asm.R3, asm.R6, 12, asm.Half), asm.Add.Imm(asm.R6, etherSize))

	// Up to two VLAN tags.
	for i := range 2 {
		tag, next := fmt.Sprint("tag", i), fmt.Sprint("untagged", i)
		add(
			asm.JEq.Imm(asm.R3, wire(etherVLAN), tag),
			asm.JNE.Imm(asm.R3, wire(etherQinQ), next),
		)
		b := has(vlanSize)
		b[0] = b[0].WithSymbol(tag)
		add(b...)
		add(
			asm.LoadMem(asm.R3, asm.R6, 2, asm.Half),
			asm.Add.Imm(asm.R6, vlanSize),
			asm.Mov.Reg(asm.R2, asm.R2).WithSymbol(next),
		)
	}
	add(
		asm.JEq.Imm(asm.R3, wire(etherIPv4), "ipv4"),
		asm.JEq.Imm(asm.R3, wire(etherIPv6), "ipv6"),
		asm.JNE.Imm(asm.R3, wire(etherPPPoE), "pass"),
	)
	add(has(pppoeSize)...)
	add(
		asm.LoadMem(asm.R3, asm.R6, 6, asm.Half),
		asm.Add.Imm(asm.R6, pppoeSize),
		asm.JEq.Imm(asm.R3, wire(pppIPv4), "ipv4"),
		asm.JEq.Imm(asm.R3, wire(pppIPv6), "ipv6"),
		asm.Ja.Label("pass"),
	)

	// Write the sender to the stack.
	b := has(ipv4Size)
	b[0] = b[0].WithSymbol("ipv4")
	add(b...)
	add(
		asm.LoadMem(asm.R3, asm.R6, ipv4Source, asm.Word),
		asm.StoreMem(asm.RFP, stackAddr+12, asm.R3, asm.Word),
		asm.Mov.Imm(asm.R3, 0),
		asm.StoreMem(asm.RFP, stackAddr, asm.R3, asm.Word),
		asm.StoreMem(asm.RFP, stackAddr+4, asm.R3, asm.Word),
		asm.StoreImm(asm.RFP, stackAddr+8, int64(binary.NativeEndian.Uint32([]byte{0, 0, 0xff, 0xff})), asm.Word),
		asm.Ja.Label("look"),
	)
	b = has(ipv6Size)
	b[0] = b[0].WithSymbol("ipv6")
	add(b...)
	for i := int16(0); i < 16; i += 4 {
		add(asm.LoadMem(asm.R3, asm.R6, ipv6Source+i, asm.Word), asm.StoreMem(asm.RFP, stackAddr+i, asm.R3, asm.Word))
	}

	at := func(r asm.Register, offset int32) asm.Instructions {
		return asm.Instructions{asm.Mov.Reg(r, asm.RFP), asm.Add.Imm(r, offset)}
	}
	add(asm.StoreImm(asm.RFP, stackKey, 128, asm.Word).WithSymbol("look"))
	add(asm.LoadMapPtr(asm.R1, f.listed.FD()))
	add(at(asm.R2, stackKey)...)
	add(
		asm.FnMapLookupElem.Call(),
		asm.JEq.Imm(asm.R0, 0, "pass"), // nearly all packets end here
		asm.LoadMem(asm.R8, asm.R0, 0, asm.Word),
		asm.LoadMapPtr(asm.R1, f.never.FD()),
	)
	add(at(asm.R2, stackKey)...)
	add(
		asm.FnMapLookupElem.Call(),
		asm.JNE.Imm(asm.R0, 0, "pass"),
		asm.FnKtimeGetNs.Call(),
		asm.StoreMem(asm.RFP, stackNow, asm.R0, asm.DWord),
		asm.LoadMapPtr(asm.R1, f.seen.FD()),
	)
	add(at(asm.R2, stackAddr)...)
	add(
		asm.FnMapLookupElem.Call(),
		asm.JEq.Imm(asm.R0, 0, "tell"),
		asm.LoadMem(asm.R1, asm.R0, 0, asm.DWord),
		asm.LoadMem(asm.R2, asm.RFP, stackNow, asm.DWord),
		asm.Sub.Reg(asm.R2, asm.R1),
		asm.LoadImm(asm.R3, int64(passEvery), asm.DWord),
		asm.JGT.Reg(asm.R2, asm.R3, "tell"),

		asm.StoreMem(asm.RFP, stackListIndex, asm.R8, asm.Word),
		asm.LoadMapPtr(asm.R1, f.dropped.FD()),
	)
	add(at(asm.R2, stackListIndex)...)
	add(
		asm.FnMapLookupElem.Call(),
		asm.JEq.Imm(asm.R0, 0, "drop"),
		asm.LoadMem(asm.R1, asm.R0, 0, asm.DWord),
		asm.Add.Imm(asm.R1, 1),
		asm.StoreMem(asm.R0, 0, asm.R1, asm.DWord), // each processor has its own
		asm.Mov.Imm(asm.R0, xdpDrop).WithSymbol("drop"),
		asm.Return(),
	)

	add(asm.LoadMapPtr(asm.R1, f.seen.FD()).WithSymbol("tell"))
	add(at(asm.R2, stackAddr)...)
	add(at(asm.R3, stackNow)...)
	add(
		asm.Mov.Imm(asm.R4, 0),
		asm.FnMapUpdateElem.Call(),
		asm.Mov.Imm(asm.R0, xdpPass).WithSymbol("pass"),
		asm.Return(),
	)
	return p
}
