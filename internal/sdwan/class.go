package sdwan

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"slices"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/link"

	"github.com/azrtydxb/Kuvryn-Guard/internal/accelerate"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

// WireGuard encrypts a packet and leaves nothing that tells how urgent it is: the
// priority, the marks and the connection are gone, and the DSCP outside is always 0. So a
// shaper on the line sees one stream, and calls wait behind downloads.
//
// Two small programs copy the class to the outside. The only thing that WireGuard keeps
// of a packet is its hash, which spreads packets over queues. The first program runs where
// packets enter a tunnel, and writes the DSCP that they should have into the hash. The
// second runs where they leave on the line, and writes it into the outer header. The shaper
// here, routers on the way and the shaper of the other site then all see it.

// classMagic in the hash says that the lowest six bits are a DSCP.
const (
	classMagic = 0x2a5 << 6
	classMask  = 0xffc0
	tcxNext    = -1
	etherSize  = 14
)

// Places in struct __sk_buff.
const skbPriority, skbHash = 32, 68

// priorityDscp is the DSCP for each class of the shaper, which sorts it into the same class.
// It has to fit render.PrioritizedBandwidths.
var priorityDscp = []struct {
	class uint32
	dscp  int32
}{{0x10001, 8 /* cs1 */}, {0x10002, 0}, {0x10003, 34 /* af41 */}, {0x10004, 46 /* ef */}}

// remember writes the DSCP of a packet, whose IP header starts at offset, into its hash. What
// a policy decided comes before the mark in the packet, as in the shaper.
func remember(offset int32) asm.Instructions {
	const buf = -8
	out := asm.Instructions{
		asm.Mov.Reg(asm.R6, asm.R1),
		asm.LoadMem(asm.R2, asm.R6, skbPriority, asm.Word),
	}
	for _, p := range priorityDscp {
		out = append(out, asm.Mov.Imm(asm.R7, p.dscp), asm.JEq.Imm32(asm.R2, int32(p.class), "write"))
	}
	return append(out,
		asm.Mov.Reg(asm.R1, asm.R6),
		asm.Mov.Imm(asm.R2, offset),
		asm.Mov.Reg(asm.R3, asm.RFP),
		asm.Add.Imm(asm.R3, buf),
		asm.Mov.Imm(asm.R4, 2),
		asm.FnSkbLoadBytes.Call(),
		asm.JNE.Imm(asm.R0, 0, "remembered"),
		asm.LoadMem(asm.R2, asm.RFP, buf, asm.Byte),
		asm.LoadMem(asm.R7, asm.RFP, buf+1, asm.Byte),
		asm.Mov.Reg(asm.R3, asm.R2),
		asm.RSh.Imm(asm.R3, 4),
		asm.JEq.Imm(asm.R3, 4, "class"),
		asm.JNE.Imm(asm.R3, 6, "remembered"),
		// The traffic class of IPv6 is spread over two bytes.
		asm.RSh.Imm(asm.R7, 4),
		asm.And.Imm(asm.R2, 0xf),
		asm.LSh.Imm(asm.R2, 4),
		asm.Or.Reg(asm.R7, asm.R2),
		asm.RSh.Imm(asm.R7, 2).WithSymbol("class"),
		// This one only means something to the proxies that accelerate.
		asm.JNE.Imm(asm.R7, accelerate.Tag, "write"),
		asm.Mov.Imm(asm.R7, 0),
		asm.LoadMem(asm.R2, asm.R6, skbHash, asm.Word).WithSymbol("write"),
		asm.RSh.Imm(asm.R2, 16),
		asm.LSh.Imm(asm.R2, 16),
		asm.Or.Imm(asm.R2, classMagic),
		asm.Or.Reg(asm.R2, asm.R7),
		asm.Mov.Reg(asm.R1, asm.R6),
		asm.FnSetHash.Call(),
		asm.Mov.Imm(asm.R0, tcxNext).WithSymbol("remembered"),
	)
}

// reveal writes the DSCP in the hash into the header of packets that come from one of the
// UDP ports of the tunnels.
func reveal(offset int32, first, ports int) asm.Instructions {
	const buf = -48
	// The ports of the packet are at a place in the buffer.
	ours := func(at int16) asm.Instructions {
		return asm.Instructions{
			asm.LoadMem(asm.R2, asm.RFP, buf+at, asm.Byte),
			asm.LSh.Imm(asm.R2, 8),
			asm.LoadMem(asm.R3, asm.RFP, buf+at+1, asm.Byte),
			asm.Or.Reg(asm.R2, asm.R3),
			asm.JLT.Imm(asm.R2, int32(first), "revealed"),
			asm.JGE.Imm(asm.R2, int32(first+ports), "revealed"),
		}
	}
	store := func(at, size int32) asm.Instructions {
		return asm.Instructions{
			asm.Mov.Reg(asm.R1, asm.R6),
			asm.Mov.Imm(asm.R2, offset+at),
			asm.Mov.Reg(asm.R3, asm.RFP),
			asm.Add.Imm(asm.R3, buf+at),
			asm.Mov.Imm(asm.R4, size),
			asm.Mov.Imm(asm.R5, 0),
			asm.FnSkbStoreBytes.Call(),
		}
	}
	out := asm.Instructions{
		asm.Mov.Reg(asm.R6, asm.R1),
		asm.LoadMem(asm.R7, asm.R6, skbHash, asm.Word),
		asm.Mov.Reg(asm.R2, asm.R7),
		asm.And.Imm(asm.R2, classMask),
		asm.JNE.Imm(asm.R2, classMagic, "revealed"),
		asm.And.Imm(asm.R7, 0x3f),
		// Every packet of WireGuard is longer than this.
		asm.Mov.Reg(asm.R1, asm.R6),
		asm.Mov.Imm(asm.R2, offset),
		asm.Mov.Reg(asm.R3, asm.RFP),
		asm.Add.Imm(asm.R3, buf),
		asm.Mov.Imm(asm.R4, 44),
		asm.FnSkbLoadBytes.Call(),
		asm.JNE.Imm(asm.R0, 0, "revealed"),
		asm.LoadMem(asm.R2, asm.RFP, buf, asm.Byte),
		asm.JEq.Imm(asm.R2, 0x45, "ipv4"),
		asm.RSh.Imm(asm.R2, 4),
		asm.JNE.Imm(asm.R2, 6, "revealed"),

		asm.LoadMem(asm.R2, asm.RFP, buf+6, asm.Byte),
		asm.JNE.Imm(asm.R2, 17, "revealed"),
	}
	out = append(out, ours(40)...)
	out = append(out,
		asm.Mov.Reg(asm.R2, asm.R7),
		asm.RSh.Imm(asm.R2, 2),
		asm.Or.Imm(asm.R2, 0x60),
		asm.StoreMem(asm.RFP, buf, asm.R2, asm.Byte),
		asm.LoadMem(asm.R2, asm.RFP, buf+1, asm.Byte),
		asm.And.Imm(asm.R2, 0x3f), // the ECN and the flow label
		asm.And.Imm(asm.R7, 3),
		asm.LSh.Imm(asm.R7, 6),
		asm.Or.Reg(asm.R2, asm.R7),
		asm.StoreMem(asm.RFP, buf+1, asm.R2, asm.Byte),
	)
	out = append(out, store(0, 2)...)
	out = append(out,
		asm.Ja.Label("revealed"),

		asm.LoadMem(asm.R2, asm.RFP, buf+9, asm.Byte).WithSymbol("ipv4"),
		asm.JNE.Imm(asm.R2, 17, "revealed"),
	)
	out = append(out, ours(20)...)
	out = append(out,
		asm.LoadMem(asm.R8, asm.RFP, buf, asm.Half),
		asm.LoadMem(asm.R2, asm.RFP, buf+1, asm.Byte),
		asm.And.Imm(asm.R2, 3), // the ECN
		asm.LSh.Imm(asm.R7, 2),
		asm.Or.Reg(asm.R2, asm.R7),
		asm.StoreMem(asm.RFP, buf+1, asm.R2, asm.Byte),
	)
	out = append(out, store(1, 1)...)
	return append(out,
		asm.Mov.Reg(asm.R1, asm.R6),
		asm.Mov.Imm(asm.R2, offset+10),
		asm.Mov.Reg(asm.R3, asm.R8),
		asm.LoadMem(asm.R4, asm.RFP, buf, asm.Half),
		asm.Mov.Imm(asm.R5, 2),
		asm.FnL3CsumReplace.Call(),
		asm.Mov.Imm(asm.R0, tcxNext).WithSymbol("revealed"),
	)
}

// Classes keeps both programs where they belong. It is called often, and does nothing while
// nothing changed.
type Classes struct {
	on    map[string]attached
	fault string
}

type attached struct {
	what string
	link link.Link
}

// place is an interface with what its program depends on.
type place struct {
	name   string
	tunnel bool
}

// places lists where c needs the programs.
func places(c model.Config) []place {
	if model.Bool(model.Sdwan(c).HideDscp) {
		return nil
	}
	var out []place
	for _, l := range model.Overlay(c) {
		out = append(out, place{l.Name, true})
		if line := (place{l.Line.Interface, false}); !slices.Contains(out, line) {
			out = append(out, line)
		}
	}
	return out
}

// Follow brings the machine in line with c.
func (s *Classes) Follow(_ context.Context, c model.Config) {
	if s.on == nil {
		s.on = map[string]attached{}
	}
	wanted := map[string]bool{}
	var errs []error
	for _, p := range places(c) {
		dev, err := net.InterfaceByName(p.name)
		if err != nil {
			continue // not there yet, or not connected
		}
		wanted[p.name] = true
		first, ports := model.SdwanPorts(c)
		what := fmt.Sprint(dev.Index, p.tunnel, len(dev.HardwareAddr), first)
		if s.on[p.name].what == what {
			continue
		}
		s.remove(p.name)
		var offset int32
		if len(dev.HardwareAddr) == 6 {
			offset = etherSize
		}
		code := reveal(offset, first, ports)
		if p.tunnel {
			code = remember(0)
		}
		l, err := attach(dev.Index, append(code, asm.Return()))
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", p.name, err))
			continue
		}
		s.on[p.name] = attached{what, l}
	}
	for name := range s.on {
		if !wanted[name] {
			s.remove(name)
		}
	}
	fault := ""
	if err := errors.Join(errs...); err != nil {
		fault = err.Error()
	}
	if fault != "" && fault != s.fault {
		slog.Warn("traffic between sites goes on without its priority on the outside of tunnels", "error", fault)
	}
	s.fault = fault
}

func (s *Classes) remove(name string) {
	if a, ok := s.on[name]; ok {
		_ = a.link.Close() // gone with its interface, perhaps
		delete(s.on, name)
	}
}

func classProgram(code asm.Instructions) (*ebpf.Program, error) {
	return ebpf.NewProgram(&ebpf.ProgramSpec{Name: "kvguard_class", Type: ebpf.SchedCLS, License: "Apache-2.0", Instructions: code})
}

func attach(index int, code asm.Instructions) (link.Link, error) {
	p, err := classProgram(code)
	if err != nil {
		return nil, err
	}
	defer p.Close() // the link keeps it
	return link.AttachTCX(link.TCXOptions{Interface: index, Program: p, Attach: ebpf.AttachTCXEgress})
}
